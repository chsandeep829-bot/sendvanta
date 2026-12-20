import { DurableObject } from "cloudflare:workers";
import { createTursoDb } from "./turso-db.js";
import { platformServices } from "./services/platform-services.js";
const COOKIE = "__Host-resend_session";
const STATE_COOKIE = "__Host-resend_oauth";
const TURNSTILE_COOKIE = "__Host-sendvanta_turnstile";
const SESSION_TTL = 60 * 60 * 24 * 14;
const SHORT_SESSION_TTL = 60 * 60 * 8;
const PASSWORD_ITERATIONS = 100000;
const PASSWORD_HASH_ROUNDS = 3;
const RESET_TOKEN_TTL = 60 * 60;
const ACCOUNT_DAILY_CAP = 500;
const MILESTONE_STEP = 100;
const GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN = "https://oauth2.googleapis.com/token";
const GOOGLE_USERINFO = "https://openidconnect.googleapis.com/v1/userinfo";

function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function fromB64url(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(s + "=".repeat((4 - s.length % 4) % 4));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
function hexBytes(hex) {
  if (!/^[0-9a-f]{64}$/i.test(hex || "")) throw new Error("TOKEN_ENCRYPTION_KEY must be 64 hex characters");
  return Uint8Array.from(hex.match(/.{2}/g), x => parseInt(x, 16));
}
function cookieValue(request, name) {
  const line = request.headers.get("Cookie") || "";
  for (const part of line.split(";")) {
    const i = part.indexOf("=");
    if (i > -1 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}
function setCookie(name, value, maxAge) {
  return `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
function clearCookie(name) {
  return `${name}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}
function json(data, status = 200, headers = {}) {
  return Response.json(data, { status, headers: { "Cache-Control": "no-store", ...headers } });
}
async function sha256(value) {
  return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))));
}
async function hmac(value, secret) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value))));
}
async function constantTimeEqual(a, b) {
  const enc = new TextEncoder();
  const [left, right] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b))
  ]);
  return crypto.subtle.timingSafeEqual(left, right);
}
async function hashPassword(password, salt) {
  // Cloudflare Workers caps a single PBKDF2 deriveBits call at 100,000 iterations.
  // Chain three domain-separated 100k rounds to retain a 300k-work password KDF.
  let material = new TextEncoder().encode(password);
  for (let round = 0; round < PASSWORD_HASH_ROUNDS; round++) {
    const roundSalt = new Uint8Array(salt.length + 1);
    roundSalt.set(salt);
    roundSalt[salt.length] = round;
    const key = await crypto.subtle.importKey("raw", material, "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: roundSalt, iterations: PASSWORD_ITERATIONS, hash: "SHA-256" }, key, 256);
    material = new Uint8Array(bits);
  }
  return "pbkdf2-chain-v1$" + b64url(material);
}
async function verifyPassword(password, saltText, expectedHash) {
  const salt = fromB64url(saltText);
  if (expectedHash.startsWith("pbkdf2-chain-v1$")) {
    return constantTimeEqual(await hashPassword(password, salt), expectedHash);
  }
  // Backward compatibility for existing single-round 100k hashes.
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: PASSWORD_ITERATIONS, hash: "SHA-256" }, key, 256);
  return constantTimeEqual(b64url(new Uint8Array(bits)), expectedHash);
}
async function validTurnstileProof(request, env) {
  const proofCookie = cookieValue(request, TURNSTILE_COOKIE);
  const [expiresText, proofSignature] = (proofCookie || "").split(".");
  const expires = Number(expiresText);
  return Number.isSafeInteger(expires) && expires >= Math.floor(Date.now() / 1000)
    && expires <= Math.floor(Date.now() / 1000) + 300 && proofSignature
    && await constantTimeEqual(proofSignature, await hmac("turnstile." + expiresText, env.SESSION_SECRET));
}
async function consumeAuthLimit(env, key, limit, windowSeconds) {
  const now = Math.floor(Date.now() / 1000);
  // One atomic UPSERT prevents concurrent requests from overwriting each other's counters.
  const row = await env.DB.prepare(
    "INSERT INTO auth_rate_limits(bucket_key,attempts,window_started_at,blocked_until) VALUES(?,1,?,0) " +
    "ON CONFLICT(bucket_key) DO UPDATE SET " +
    "attempts=CASE WHEN auth_rate_limits.blocked_until>? THEN auth_rate_limits.attempts WHEN auth_rate_limits.window_started_at<=? THEN 1 ELSE auth_rate_limits.attempts+1 END, " +
    "window_started_at=CASE WHEN auth_rate_limits.blocked_until>? THEN auth_rate_limits.window_started_at WHEN auth_rate_limits.window_started_at<=? THEN excluded.window_started_at ELSE auth_rate_limits.window_started_at END " +
    "RETURNING attempts,blocked_until"
  ).bind(key, now, now, now - windowSeconds, now, now - windowSeconds).first();
  if (!row || row.blocked_until > now) return false;
  if (row.attempts > limit) {
    await env.DB.prepare("UPDATE auth_rate_limits SET blocked_until=? WHERE bucket_key=?").bind(now + windowSeconds, key).run();
    return false;
  }
  return true;
}
function renderSystemEmailTemplate(source, variables, html = false) {
  return String(source || "").replace(/{{\s*([A-Za-z_][A-Za-z0-9_]*)\s*}}/g, (match, key) => {
    if (!Object.prototype.hasOwnProperty.call(variables, key)) throw new Error("Missing transactional email variable: " + key);
    const value = String(variables[key] ?? "");
    return html ? escapeTemplateHtml(value) : value;
  });
}
function systemEmailConfigured(env) {
  return Boolean((env.RESEND_API_KEY && env.RESEND_FROM_EMAIL) || env.SENDVANTA_API_KEY);
}
async function systemEmailReady(env) {
  if (env.RESEND_API_KEY && env.RESEND_FROM_EMAIL) return { ready: true, provider: "resend", reason: null };
  if (!env.SENDVANTA_API_KEY || !env.DB) return { ready: false, provider: "not-configured", reason: "Transactional email provider is not configured." };
  const keyHash = await sha256(env.SENDVANTA_API_KEY);
  const key = await env.DB.prepare("SELECT user_id FROM api_keys WHERE key_hash=? AND revoked_at IS NULL").bind(keyHash).first();
  if (!key) return { ready: false, provider: "sendvanta-gmail-fallback", reason: "The configured Sendvanta API key is invalid or revoked." };
  const mailbox = await env.DB.prepare(
    "SELECT id FROM gmail_accounts WHERE user_id=? UNION ALL SELECT user_id AS id FROM oauth_tokens WHERE user_id=? LIMIT 1"
  ).bind(key.user_id, key.user_id).first();
  if (!mailbox) return { ready: false, provider: "sendvanta-gmail-fallback", reason: "The API key owner has no connected Gmail mailbox." };
  const templates = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM system_email_templates WHERE template_key IN ('confirm_registration','password_reset')"
  ).first();
  if (Number(templates?.total || 0) !== 2) return { ready: false, provider: "sendvanta-gmail-fallback", reason: "Required account verification or password reset template is missing." };
  return { ready: true, provider: "sendvanta-gmail-fallback", reason: null };
}
async function sendSystemEmail(templateKey, email, variables, env) {
  // Prefer a dedicated transactional provider so account verification and
  // password reset do not depend on a customer workspace/API key/Gmail mailbox.
  if (env.RESEND_API_KEY && env.RESEND_FROM_EMAIL) {
    const template = await getTemplateForUser(env, null, { template_key: templateKey });
    if (!template) throw new Error("Built-in transactional email template is missing: " + templateKey);
    const subject = renderTemplateString(template.subject, variables).trim();
    const text = renderTemplateString(template.text_body || "", variables).trim();
    const html = template.html_body ? renderTemplateString(template.html_body, variables, true) : undefined;
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: "Bearer " + env.RESEND_API_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ from: env.RESEND_FROM_EMAIL, to: [email], subject, text, ...(html ? { html } : {}) })
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = result.message || result.error?.message || result.error || "Resend rejected the transactional email.";
      throw new Error(String(detail).slice(0, 300));
    }
    return { id: result.id || null, provider: "resend" };
  }
  if (!env.SENDVANTA_API_KEY) throw new Error("Transactional email is not configured. Set RESEND_API_KEY and RESEND_FROM_EMAIL.");
  const internalRequest = new Request(new URL("/v1/emails", env.APP_BASE_URL || "https://sendvanta.s-d.us.ci"), {
    method: "POST",
    headers: { Authorization: "Bearer " + env.SENDVANTA_API_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({ to: email, template_key: templateKey, variables })
  });
  const response = await handle(internalRequest, env);
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error || "Sendvanta could not deliver the transactional email.");
  return result;
}
async function notifySystemEmail(templateKey, email, variables, env) {
  try { return await sendSystemEmail(templateKey, email, variables, env); }
  catch (error) { console.error("system_email_delivery_failed", { template: templateKey, message: error.message }); return null; }
}
async function sendEmailVerification(email, token, env, origin) {
  const verifyUrl = new URL("/verify-email", origin);
  verifyUrl.searchParams.set("token", token);
  await sendSystemEmail("confirm_registration", email, {verify_url:verifyUrl.toString(),user_email:email}, env);
}
async function sendPasswordResetEmail(email, token, env, origin) {
  const resetUrl = new URL("/reset-password", origin);
  resetUrl.searchParams.set("token", token);
  return sendSystemEmail("password_reset", email, {
    reset_url: resetUrl.toString(),
    user_email: email
  }, env);
}
async function encrypt(value, env) {
  const key = await crypto.subtle.importKey("raw", hexBytes(env.TOKEN_ENCRYPTION_KEY), "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(value));
  return b64url(iv) + "." + b64url(new Uint8Array(cipher));
}
async function decrypt(value, env) {
  const [iv, data] = value.split(".");
  if (!iv || !data) throw new Error("Stored Gmail authorization is invalid. Reconnect the account.");
  const key = await crypto.subtle.importKey("raw", hexBytes(env.TOKEN_ENCRYPTION_KEY), "AES-GCM", false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64url(iv) }, key, fromB64url(data));
  return new TextDecoder().decode(plain);
}
function configReady(env) {
  return Boolean(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET && env.SESSION_SECRET && /^[0-9a-f]{64}$/i.test(env.TOKEN_ENCRYPTION_KEY || "") && env.DB);
}
async function sessionUser(request, env) {
  const raw = cookieValue(request, COOKIE);
  if (!raw || !env.DB) return null;
  const hash = await sha256(raw);
  const row = await env.DB.prepare("SELECT s.user_id,s.expires_at,u.email,u.name,u.picture FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id_hash=?").bind(hash).first();
  if (!row || row.expires_at < Math.floor(Date.now() / 1000)) {
    if (row) await env.DB.prepare("DELETE FROM sessions WHERE id_hash=?").bind(hash).run();
    return null;
  }
  return { id: row.user_id, email: row.email, name: row.name, picture: row.picture };
}
async function saveSession(userId, env, rememberMe = true) {
  const raw = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const now = Math.floor(Date.now() / 1000);
  const ttl = rememberMe ? SESSION_TTL : SHORT_SESSION_TTL;
  await env.DB.prepare("INSERT INTO sessions(id_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)").bind(await sha256(raw), userId, now + ttl, now).run();
  return { raw, ttl };
}
async function exchangeCode(code, env, redirectUri) {
  const res = await fetch(GOOGLE_TOKEN, {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ code, client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, redirect_uri: redirectUri, grant_type: "authorization_code" })
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error_description || data.error || "Google token exchange failed");
  return data;
}
async function accountRows(user, env) {
  const rows = await env.DB.prepare("SELECT id,email,name,picture,is_primary,created_at FROM gmail_accounts WHERE user_id=? ORDER BY is_primary DESC,created_at ASC").bind(user.id).all();
  const accounts = rows.results || [];
  const legacy = await env.DB.prepare("SELECT u.id,u.email,u.name,u.picture,u.created_at FROM oauth_tokens t JOIN users u ON u.id=t.user_id WHERE t.user_id=?").bind(user.id).first();
  if (legacy && !accounts.some(a => a.email.toLowerCase() === legacy.email.toLowerCase())) {
    accounts.push({ id: user.id, email: legacy.email, name: legacy.name, picture: legacy.picture, is_primary: accounts.length ? 0 : 1, created_at: legacy.created_at, legacy: true });
    accounts.sort((a, b) => Number(b.is_primary) - Number(a.is_primary));
  }
  const now = Math.floor(Date.now() / 1000);
  const usage = await env.DB.prepare("SELECT account_id,COUNT(*) AS sent FROM email_logs WHERE user_id=? AND status='sent' AND created_at>? GROUP BY account_id").bind(user.id, now - 86400).all();
  const counts = new Map((usage.results || []).map(x => [x.account_id, x.sent]));
  return accounts.map(a => ({ ...a, sent_24h: counts.get(a.id) || 0, daily_app_limit: ACCOUNT_DAILY_CAP, limit_reached: (counts.get(a.id) || 0) >= ACCOUNT_DAILY_CAP }));
}
async function accessTokenFor(accountId, userId, env) {
  let row = await env.DB.prepare("SELECT id,encrypted_access_token,encrypted_refresh_token,access_expires_at,scope FROM gmail_accounts WHERE id=? AND user_id=?").bind(accountId, userId).first();
  let legacy = false;
  if (!row && accountId === userId) {
    row = await env.DB.prepare("SELECT user_id AS id,encrypted_access_token,encrypted_refresh_token,access_expires_at,scope FROM oauth_tokens WHERE user_id=?").bind(userId).first();
    legacy = Boolean(row);
  }
  if (!row) throw new Error("Select a connected Gmail account first.");
  if (row.access_expires_at > Math.floor(Date.now() / 1000) + 60) return decrypt(row.encrypted_access_token, env);
  if (!row.encrypted_refresh_token) throw new Error("Gmail authorization expired. Reconnect this account.");
  const refresh = await decrypt(row.encrypted_refresh_token, env);
  const res = await fetch(GOOGLE_TOKEN, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, refresh_token: refresh, grant_type: "refresh_token" }) });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error_description || "Could not refresh Gmail authorization. Reconnect this account.");
  const now = Math.floor(Date.now() / 1000);
  const encrypted = await encrypt(data.access_token, env);
  if (legacy) {
    await env.DB.prepare("UPDATE oauth_tokens SET encrypted_access_token=?,access_expires_at=?,updated_at=? WHERE user_id=?").bind(encrypted, now + (data.expires_in || 3600), now, userId).run();
  } else {
    await env.DB.prepare("UPDATE gmail_accounts SET encrypted_access_token=?,access_expires_at=?,updated_at=? WHERE id=? AND user_id=?").bind(encrypted, now + (data.expires_in || 3600), now, accountId, userId).run();
  }
  return data.access_token;
}
async function createMilestoneNotification(userId, accountId, sentCount, env) {
  if (sentCount < MILESTONE_STEP || sentCount % MILESTONE_STEP !== 0) return;
  const account = await env.DB.prepare("SELECT email FROM gmail_accounts WHERE id=? AND user_id=?").bind(accountId, userId).first()
    || await env.DB.prepare("SELECT email FROM users WHERE id=?").bind(userId).first();
  const atLimit = sentCount >= ACCOUNT_DAILY_CAP;
  const title = atLimit ? "500 emails sent from this account" : `${sentCount} emails sent`;
  const message = atLimit
    ? `${account?.email || "This Gmail account"} has reached the app's 500-email rolling 24-hour safety cap. Connect another Gmail account and select it manually only if its use complies with Google's limits and policies.`
    : `${sentCount} successful emails have been sent from ${account?.email || "your Gmail account"} in the last 24 hours.`;
  await env.DB.prepare("INSERT OR IGNORE INTO notifications(id,user_id,account_id,kind,title,message,threshold_count,is_read,created_at) VALUES(?,?,?,?,?,?,?,0,?)")
    .bind(crypto.randomUUID(), userId, accountId, "email_milestone", title, message, sentCount, Math.floor(Date.now() / 1000)).run();
  const owner=await env.DB.prepare("SELECT email FROM users WHERE id=?").bind(userId).first();
  if(owner?.email) await notifySystemEmail("usage_milestone",owner.email,{count:String(sentCount),mailbox_email:account?.email||"your Gmail mailbox",dashboard_url:env.APP_BASE_URL||"https://sendvanta.s-d.us.ci"},env);
}

async function apiKeyUser(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const match = auth.match(/^Bearer (sv_live_[A-Za-z0-9_-]{32,})$/);
  if (!match) return null;
  const hash = await sha256(match[1]);
  const row = await env.DB.prepare("SELECT k.id,k.user_id FROM api_keys k WHERE k.key_hash=? AND k.revoked_at IS NULL").bind(hash).first();
  if (!row) return null;
  await env.DB.prepare("UPDATE api_keys SET last_used_at=? WHERE id=?").bind(Math.floor(Date.now()/1000), row.id).run();
  const user = await env.DB.prepare("SELECT id,email,name,picture FROM users WHERE id=?").bind(row.user_id).first();
  return user || null;
}
function escapeTemplateHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function renderTemplateString(source, variables, html = false) {
  return String(source || "").replace(/{{\s*([a-zA-Z0-9_]+)\s*}}/g, (_, key) => {
    if (!variables || !Object.prototype.hasOwnProperty.call(variables, key)) throw new Error("Missing template variable: " + key);
    const value = String(variables[key] ?? "");
    return html ? escapeTemplateHtml(value) : value;
  });
}
async function getTemplateForUser(env, user, body) {
  if (body.template_key) {
    const row = await env.DB.prepare("SELECT template_key AS id,name,subject,html_body,text_body,variables_json FROM system_email_templates WHERE template_key=?").bind(String(body.template_key)).first();
    if (!row) throw new Error("Built-in email template not found.");
    return row;
  }
  if (body.template_id) {
    const row = await env.DB.prepare("SELECT id,name,subject,body AS text_body FROM email_templates WHERE id=? AND user_id=?").bind(String(body.template_id), user.id).first();
    if (!row) throw new Error("Your email template was not found.");
    return row;
  }
  return null;
}
async function sendGmailMessage({user, accountId, to, subject, message, htmlMessage}, env, now) {
  const id = crypto.randomUUID();
  let providerMessageId = null;
  // Expire abandoned reservations, then atomically reserve one of the 500 slots.
  await env.DB.prepare("UPDATE email_logs SET status='failed',error='Send reservation expired before provider confirmation.' WHERE status='pending' AND created_at<?").bind(now - 900).run();
  const reservation = await env.DB.prepare(
    "INSERT INTO email_logs(id,user_id,recipient,subject,status,provider_message_id,error,created_at,account_id) " +
    "SELECT ?,?,?,?,'pending',NULL,NULL,?,? WHERE " +
    "(SELECT COUNT(*) FROM email_logs WHERE user_id=? AND account_id=? AND created_at>? AND status IN ('sent','pending')) < ?"
  ).bind(id, user.id, to, subject, now, accountId, user.id, accountId, now - 86400, ACCOUNT_DAILY_CAP).run();
  if (!reservation.meta?.changes) {
    throw Object.assign(new Error("Mailbox reached the 500 successful-or-in-progress send rolling 24-hour app safety cap."), { code: "ACCOUNT_LIMIT_REACHED" });
  }
  try {
    const access = await accessTokenFor(accountId, user.id, env);
    const headers = ["To: " + to, "Subject: " + subject, "MIME-Version: 1.0"];
    let mime;
    if (htmlMessage) {
      const boundary = "sendvanta_" + crypto.randomUUID().replace(/-/g, "");
      headers.push("Content-Type: multipart/alternative; boundary=" + boundary);
      mime = headers.join("\r\n") + "\r\n\r\n--" + boundary + "\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + (message || "") + "\r\n--" + boundary + "\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + htmlMessage + "\r\n--" + boundary + "--";
    } else {
      headers.push("Content-Type: text/plain; charset=UTF-8");
      mime = headers.join("\r\n") + "\r\n\r\n" + message;
    }
    const raw = b64url(new TextEncoder().encode(mime));
    const sent = await fetch("https://gmail.googleapis.com/gmail/v1/users/me/messages/send", {
      method: "POST",
      headers: { Authorization: "Bearer " + access, "Content-Type": "application/json" },
      body: JSON.stringify({ raw })
    });
    const result = await sent.json();
    if (!sent.ok) throw new Error(result.error?.message || "Gmail send failed. Check the selected Gmail mailbox authorization.");
    providerMessageId = result.id || null;
    await env.DB.prepare("UPDATE email_logs SET status='sent',provider_message_id=?,error=NULL WHERE id=? AND user_id=?").bind(providerMessageId, id, user.id).run();
  } catch (error) {
    await env.DB.prepare("UPDATE email_logs SET status='failed',error=? WHERE id=? AND user_id=?").bind(String(error.message || "Gmail send failed.").slice(0, 500), id, user.id).run();
    throw error;
  }
  const after = await env.DB.prepare("SELECT COUNT(*) AS n FROM email_logs WHERE user_id=? AND account_id=? AND created_at>? AND status='sent'").bind(user.id, accountId, now - 86400).first();
  const count = after?.n || 1;
  await createMilestoneNotification(user.id, accountId, count, env);
  return { id, provider_message_id: providerMessageId, account_id: accountId, sent_24h: count, limit: ACCOUNT_DAILY_CAP };
}


async function databaseInternalFetch(env, path, init = {}) {
  if (!env.SANDEEP_DB) throw new Error("Sandeep Database is not deployed.");
  const stub = env.SANDEEP_DB.get(env.SANDEEP_DB.idFromName("sendvanta-primary"));
  return stub.fetch(new Request("http://sandeep-database" + path, init));
}

async function publicDatabaseApi(request, env, url) {
  const user = await apiKeyUser(request, env);
  if (!user) return json({ error: "A valid Sendvanta Bearer API key is required." }, 401);
  const base = "/v1/database";
  let parts;
  try { parts = url.pathname.slice(base.length).split("/").filter(Boolean).map(decodeURIComponent); }
  catch { return json({ error: "Malformed URL path." }, 400); }
  const prefix = "user:" + user.id + ":";
  const tablePrefix = "u_" + (await sha256(user.id)).slice(0, 12).replace(/[^A-Za-z0-9]/g, "x") + "_";
  const tableName = name => tablePrefix + name;

  try {
    if (parts.length === 1 && parts[0] === "health" && request.method === "GET") {
      const response = await databaseInternalFetch(env, "/health");
      const data = await response.json();
      return json({ online: response.ok && data.status === "ok", database: data }, response.ok ? 200 : 502);
    }
    if (parts[0] === "kv" && parts.length === 1 && request.method === "GET") {
      const response = await databaseInternalFetch(env, "/v1/kv");
      if (!response.ok) return json({ error: "Database request failed." }, 502);
      const rows = await response.json();
      return json({ items: rows.filter(row => row.key.startsWith(prefix)).map(row => ({ key: row.key.slice(prefix.length), value: row.value })) });
    }
    if (parts[0] === "kv" && parts.length === 2) {
      const key = prefix + parts[1];
      if (!parts[1] || parts[1].length > 240) return json({ error: "Key must contain 1–240 characters." }, 400);
      if (request.method === "GET") {
        const response = await databaseInternalFetch(env, "/v1/kv/" + encodeURIComponent(key));
        if (response.status === 404) return json({ error: "Key not found." }, 404);
        if (!response.ok) return json({ error: "Database request failed." }, 502);
        return json(await response.json());
      }
      if (request.method === "PUT") {
        const body = await request.json();
        if (typeof body.value !== "string") return json({ error: "value must be a string." }, 400);
        const response = await databaseInternalFetch(env, "/v1/kv/" + encodeURIComponent(key), { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ value: body.value }) });
        return response.ok ? json({ ok: true }) : json({ error: await response.text() }, 502);
      }
      if (request.method === "DELETE") {
        const response = await databaseInternalFetch(env, "/v1/kv/" + encodeURIComponent(key), { method: "DELETE" });
        return response.status === 404 ? json({ error: "Key not found." }, 404) : response.ok ? json({ ok: true }) : json({ error: "Database request failed." }, 502);
      }
    }
    if (parts[0] === "tables" && parts.length === 1 && request.method === "GET") {
      const response = await databaseInternalFetch(env, "/v1/tables");
      if (!response.ok) return json({ error: "Database request failed." }, 502);
      const tables = await response.json();
      return json({ tables: tables.filter(t => t.name.startsWith(tablePrefix)).map(t => ({ ...t, name: t.name.slice(tablePrefix.length) })) });
    }
    if (parts[0] === "tables" && parts.length === 2) {
      const name = parts[1];
      if (!/^[A-Za-z][A-Za-z0-9_]{0,39}$/.test(name)) return json({ error: "Invalid table name." }, 400);
      const internalName = encodeURIComponent(tableName(name));
      if (request.method === "POST") {
        const body = await request.json();
        if (!Array.isArray(body.columns) || !body.columns.length || body.columns.length > 100 || body.columns.some(c => typeof c !== "string" || !/^[A-Za-z][A-Za-z0-9_]{0,62}$/.test(c))) return json({ error: "Provide 1–100 valid column names." }, 400);
        const response = await databaseInternalFetch(env, "/v1/tables/" + internalName, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ columns: body.columns }) });
        return response.ok ? json({ ok: true, name }, 201) : json({ error: await response.text() }, response.status);
      }
      if (request.method === "GET") {
        const response = await databaseInternalFetch(env, "/v1/tables/" + internalName);
        if (!response.ok) return json({ error: await response.text() }, response.status);
        const data = await response.json();
        return json({ ...data, name });
      }
    }
    if (parts[0] === "tables" && parts.length === 3 && parts[2] === "rows" && request.method === "POST") {
      const name = parts[1];
      if (!/^[A-Za-z][A-Za-z0-9_]{0,39}$/.test(name)) return json({ error: "Invalid table name." }, 400);
      const body = await request.json();
      if (!body.row || typeof body.row !== "object" || Array.isArray(body.row)) return json({ error: "row must be a JSON object." }, 400);
      const response = await databaseInternalFetch(env, "/v1/tables/" + encodeURIComponent(tableName(name)) + "/rows", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ row: body.row }) });
      return json(await response.json(), response.status);
    }
    if (parts[0] === "tables" && parts.length === 4 && parts[2] === "rows") {
      const name = parts[1], id = parts[3];
      if (!/^[A-Za-z][A-Za-z0-9_]{0,39}$/.test(name) || !/^\d+$/.test(id)) return json({ error: "Invalid table name or row ID." }, 400);
      const internalPath = "/v1/tables/" + encodeURIComponent(tableName(name)) + "/rows/" + id;
      if (request.method === "PUT") {
        const body = await request.json();
        if (!body.row || typeof body.row !== "object" || Array.isArray(body.row)) return json({ error: "row must be a JSON object." }, 400);
        const response = await databaseInternalFetch(env, internalPath, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ row: body.row }) });
        return response.status === 204 ? json({ ok: true }) : json({ error: await response.text() }, response.status);
      }
      if (request.method === "DELETE") {
        const response = await databaseInternalFetch(env, internalPath, { method: "DELETE" });
        return response.status === 204 ? json({ ok: true }) : json({ error: await response.text() }, response.status);
      }
    }
    return json({ error: "Database API endpoint not found." }, 404);
  } catch (error) {
    return json({ error: error.message || "Database operation failed." }, 502);
  }
}

async function handle(request, env) {
  const platformUrl = new URL(request.url);
  if (platformUrl.pathname.startsWith("/api/platform/")) return platformServices(request, env, await sessionUser(request, env), platformUrl);
  const url = new URL(request.url);
  if (url.pathname.startsWith("/v1/database/")) return publicDatabaseApi(request, env, url);
  if (url.pathname === "/v1/emails/") url.pathname = "/v1/emails";
  const redirectUri = url.origin + "/auth/google/callback";
  const now = Math.floor(Date.now() / 1000);

  if (url.pathname === "/api/health") {
    const mail = await systemEmailReady(env);
    return json({ status: "ok", service: "sendvanta", provider: "gmail-api", configured: configReady(env), database: Boolean(env.DB), turnstile_configured: Boolean(env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET), account_verification_email_configured: mail.ready, password_reset_email_configured: mail.ready, transactional_email_provider: mail.provider, transactional_email_ready: mail.ready, transactional_email_issue: mail.reason });
  }

  if (url.pathname === "/api/public-config" && request.method === "GET") {
    return json({ app_name: "Sendvanta", publisher: "Sandeep Developments", turnstile_site_key: env.TURNSTILE_SITE_KEY || "", turnstile_configured: Boolean(env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET) });
  }

  if (url.pathname === "/api/turnstile/verify" && request.method === "POST") {
    if (!env.TURNSTILE_SECRET || !env.TURNSTILE_SITE_KEY) return json({ error: "Cloudflare Turnstile is not configured yet. Please try again later." }, 503);
    const origin = request.headers.get("Origin");
    if (origin && origin !== url.origin) return json({ error: "Request origin is not allowed." }, 403);
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid verification request." }, 400); }
    const token = String(body.token || "");
    if (!token || token.length > 2048) return json({ error: "Complete the I'm not a robot check first." }, 400);
    const verifyBody = new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: token });
    const remoteIp = request.headers.get("CF-Connecting-IP");
    if (remoteIp) verifyBody.set("remoteip", remoteIp);
    let verification;
    try {
      const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: verifyBody
      });
      verification = await response.json();
      if (!response.ok) throw new Error("Turnstile verification service unavailable.");
    } catch {
      return json({ error: "Could not verify the security check. Please try again." }, 502);
    }
    if (verification.success !== true || verification.action !== "login" || verification.hostname !== url.hostname) {
      return json({ error: "Robot verification failed. Please complete the check again." }, 403);
    }
    const expires = Math.floor(Date.now() / 1000) + 300;
    const proof = String(expires);
    const signature = await hmac("turnstile." + proof, env.SESSION_SECRET);
    return json({ ok: true }, 200, { "Set-Cookie": setCookie(TURNSTILE_COOKIE, proof + "." + signature, 300) });
  }

  if (url.pathname === "/api/auth/register" && request.method === "POST") {
    if (!env.DB || !env.SESSION_SECRET || !await validTurnstileProof(request, env)) return json({ error: "Complete the security check and try again." }, 403);
    if (!(await systemEmailReady(env)).ready) return json({ error: "Transactional email is not ready. Please contact support." }, 503);
    let body; try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }
    const email = String(body.email || "").trim().toLowerCase(), password = String(body.password || "");
    if (!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(email) || email.length > 254) return json({ error: "Enter a valid email address." }, 400);
    if (password.length < 10 || password.length > 128) return json({ error: "Password must be between 10 and 128 characters." }, 400);
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    if (!await consumeAuthLimit(env, "register:" + await sha256(ip), 5, 3600)) return json({ error: "Too many attempts. Please try again later." }, 429);
    if (await env.DB.prepare("SELECT id FROM users WHERE lower(email)=?").bind(email).first()) return json({ error: "An account with this email already exists. Sign in instead." }, 409);
    const now = Math.floor(Date.now() / 1000), userId = crypto.randomUUID(), salt = crypto.getRandomValues(new Uint8Array(16));
    const token = b64url(crypto.getRandomValues(new Uint8Array(32))), tokenHash = await sha256(token);
    try {
      await env.DB.batch([
        env.DB.prepare("INSERT INTO users(id,google_sub,email,name,picture,created_at,updated_at) VALUES(?,?,?,?,?,?,?)").bind(userId, "password:" + email, email, "", "", now, now),
        env.DB.prepare("INSERT INTO password_credentials(user_id,password_salt,password_hash,created_at,updated_at) VALUES(?,?,?,?,?)").bind(userId, b64url(salt), await hashPassword(password, salt), now, now),
        env.DB.prepare("INSERT INTO email_verification_tokens(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)").bind(tokenHash, userId, now + 86400, now)
      ]);
      await sendEmailVerification(email, token, env, env.APP_BASE_URL || url.origin);
    } catch (e) {
      await env.DB.prepare("DELETE FROM users WHERE id=?").bind(userId).run();
      console.error("email_verification_delivery_failed", { message: e.message });
      return json({ error: "Could not create the account or send its verification email. Please try again later." }, 502);
    }
    return json({ ok: true, message: "Account created. Check your inbox and verify your email before signing in." }, 201);
  }

  if (url.pathname === "/api/auth/verify-email" && request.method === "POST") {
    let body; try { body = await request.json(); } catch { return json({ error: "Invalid verification request." }, 400); }
    const token = String(body.token || "");
    if (!token || token.length > 128) return json({ error: "Verification link is invalid or expired." }, 400);
    const tokenHash = await sha256(token), now = Math.floor(Date.now() / 1000);
    const row = await env.DB.prepare("SELECT user_id FROM email_verification_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>?").bind(tokenHash, now).first();
    if (!row) return json({ error: "Verification link is invalid or expired. Create a new account or contact support." }, 400);
    const claimed = await env.DB.prepare("UPDATE email_verification_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL AND expires_at>?").bind(now, tokenHash, now).run();
    if (!claimed.meta?.changes) return json({ error: "This verification link has already been used." }, 400);
    await env.DB.prepare("INSERT INTO email_verifications(user_id,verified_at) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET verified_at=excluded.verified_at").bind(row.user_id, now).run();
    await env.DB.prepare("DELETE FROM email_verification_tokens WHERE user_id=? AND token_hash<>?").bind(row.user_id, tokenHash).run();
    const verifiedUser=await env.DB.prepare("SELECT email FROM users WHERE id=?").bind(row.user_id).first();
    if(verifiedUser?.email) await notifySystemEmail("welcome",verifiedUser.email,{user_email:verifiedUser.email,dashboard_url:env.APP_BASE_URL||url.origin},env);
    return json({ ok: true, message: "Email verified. You can now sign in." });
  }

  if (url.pathname === "/api/auth/login" && request.method === "POST") {
    if (!env.DB || !env.SESSION_SECRET || !await validTurnstileProof(request, env)) return json({ error: "Complete the security check and try again." }, 403);
    let body; try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }
    const email = String(body.email || "").trim().toLowerCase(), password = String(body.password || "");
    if (!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(email) || email.length > 254 || !password || password.length > 128) return json({ error: "Invalid email or password." }, 400);
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    if (!await consumeAuthLimit(env, "login-ip:" + await sha256(ip), 12, 900) || !await consumeAuthLimit(env, "login-email:" + await sha256(email), 8, 900)) return json({ error: "Too many sign-in attempts. Please try again later." }, 429);
    const row = await env.DB.prepare("SELECT u.id,c.password_salt,c.password_hash FROM users u JOIN password_credentials c ON c.user_id=u.id JOIN email_verifications v ON v.user_id=u.id WHERE lower(u.email)=?").bind(email).first();
    if (!row || !await verifyPassword(password, row.password_salt, row.password_hash)) return json({ error: "Email or password is incorrect." }, 401);
    const session = await saveSession(row.id, env, body.remember_me === true);
    await notifySystemEmail("new_login",email,{signed_in_at:new Date().toISOString(),support_email:"sandeepf659@gmail.com"},env);
    return json({ ok: true }, 200, { "Set-Cookie": setCookie(COOKIE, session.raw, session.ttl) });
  }

  if (url.pathname === "/api/auth/forgot-password" && request.method === "POST") {
    if (!env.DB || !env.SESSION_SECRET || !await validTurnstileProof(request, env)) return json({ error: "Complete the security check and try again." }, 403);
    if (!systemEmailConfigured(env)) return json({ error: "Password reset email is not configured yet. Please contact support." }, 503);
    let body; try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }
    const email = String(body.email || "").trim().toLowerCase();
    if (!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(email) || email.length > 254) return json({ error: "Enter a valid email address." }, 400);
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    if (!await consumeAuthLimit(env, "reset-ip-email:" + await sha256(ip + "|" + email), 5, 300) || !await consumeAuthLimit(env, "reset-email:" + await sha256(email), 5, 300)) return json({ error: "Too many requests. Please try again later." }, 429);
    const account = await env.DB.prepare("SELECT u.id,EXISTS(SELECT 1 FROM password_credentials c WHERE c.user_id=u.id) AS has_password,(u.google_sub IS NOT NULL AND u.google_sub<>'') OR EXISTS(SELECT 1 FROM email_verifications v WHERE v.user_id=u.id) AS is_verified FROM users u WHERE lower(u.email)=?").bind(email).first();
    if (!account) return json({ error: "This email address is not registered. Please create an account first.", code: "ACCOUNT_NOT_REGISTERED" }, 404);
    if (!account.is_verified) return json({ error: "This account's email is not verified yet. Verify your email before requesting a password reset.", code: "EMAIL_NOT_VERIFIED" }, 409);
    const token = b64url(crypto.getRandomValues(new Uint8Array(32))), tokenHash = await sha256(token), created = Math.floor(Date.now() / 1000);
    await env.DB.prepare("DELETE FROM password_reset_tokens WHERE user_id=?").bind(account.id).run();
    await env.DB.prepare("INSERT INTO password_reset_tokens(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)").bind(tokenHash, account.id, created + RESET_TOKEN_TTL, created).run();
    try { await sendPasswordResetEmail(email, token, env, env.APP_BASE_URL || url.origin); }
    catch (e) { await env.DB.prepare("DELETE FROM password_reset_tokens WHERE token_hash=?").bind(tokenHash).run(); console.error("password_reset_delivery_failed", { message: e.message }); const detail = String(e.message || "Unknown email delivery error").replace(/[\r\n]/g, " ").slice(0, 240); return json({ error: "Password reset email delivery failed: " + detail }, 502); }
    return json({ ok: true, message: "Password reset email sent." });
  }

  if (url.pathname === "/api/auth/reset-password" && request.method === "POST") {
    let body; try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }
    const token = String(body.token || ""), password = String(body.password || "");
    if (!token || token.length > 128 || password.length < 10 || password.length > 128) return json({ error: "Use a valid reset link and a password between 10 and 128 characters." }, 400);
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    if (!await consumeAuthLimit(env, "reset-complete:" + await sha256(ip), 10, 900)) return json({ error: "Too many attempts. Please try again later." }, 429);
    const tokenHash = await sha256(token), now = Math.floor(Date.now() / 1000);
    const reset = await env.DB.prepare("SELECT user_id FROM password_reset_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>?").bind(tokenHash, now).first();
    if (!reset) return json({ error: "This password reset link is invalid or has expired. Request a new one." }, 400);
    const claimed = await env.DB.prepare("UPDATE password_reset_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL AND expires_at>?").bind(now, tokenHash, now).run();
    if (!claimed.meta?.changes) return json({ error: "This password reset link has already been used." }, 400);
    const salt = crypto.getRandomValues(new Uint8Array(16));
    await env.DB.prepare("INSERT INTO password_credentials(user_id,password_salt,password_hash,updated_at) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET password_salt=excluded.password_salt,password_hash=excluded.password_hash,updated_at=excluded.updated_at").bind(reset.user_id, b64url(salt), await hashPassword(password, salt), now).run();
    await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(reset.user_id).run();
    await env.DB.prepare("DELETE FROM password_reset_tokens WHERE user_id=? AND token_hash<>?").bind(reset.user_id, tokenHash).run();
    const changedUser=await env.DB.prepare("SELECT email FROM users WHERE id=?").bind(reset.user_id).first();
    if(changedUser?.email) await notifySystemEmail("password_changed",changedUser.email,{support_email:"sandeepf659@gmail.com",dashboard_url:env.APP_BASE_URL||url.origin},env);
    return json({ ok: true, message: "Password updated. Please sign in with your new password." });
  }

  if (url.pathname === "/login") {
    const asset = await env.ASSETS.fetch(new Request(new URL("/login.html", url)));
    const html = (await asset.text()).replaceAll("__TURNSTILE_SITE_KEY__", env.TURNSTILE_SITE_KEY || "");
    return new Response(html, { status: asset.status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });
  }
  if (url.pathname === "/terms") return env.ASSETS.fetch(new Request(new URL("/terms.html", url)));
  if (url.pathname === "/privacy") return env.ASSETS.fetch(new Request(new URL("/privacy.html", url)));

  if (url.pathname === "/auth/google") {
    if (!configReady(env)) return json({ error: "Google OAuth is not configured. Add the four Worker secrets and D1 binding." }, 503);
    const mode = url.searchParams.get("mode") === "connect" ? "connect" : "login";
    const currentUser = mode === "connect" ? await sessionUser(request, env) : null;
    if (mode === "connect" && !currentUser) return new Response(null, { status: 302, headers: { Location: "/login?login_required=1" } });
    if (mode === "login" && !await validTurnstileProof(request, env)) return new Response(null, { status: 302, headers: { Location: "/login?verify=1", "Set-Cookie": clearCookie(TURNSTILE_COOKIE), "Cache-Control": "no-store" } });
    const state = b64url(crypto.getRandomValues(new Uint8Array(24)));
    const targetUserId = currentUser?.id || "-";
    const signed = [state, mode, targetUserId].join(".");
    const signature = await hmac(signed, env.SESSION_SECRET);
    const auth = new URL(GOOGLE_AUTH);
    auth.search = new URLSearchParams({ client_id: env.GOOGLE_CLIENT_ID, redirect_uri: redirectUri, response_type: "code", scope: "openid email profile https://www.googleapis.com/auth/gmail.send", access_type: "offline", prompt: "consent select_account", include_granted_scopes: "true", state }).toString();
    const headers = new Headers({ Location: auth.toString(), "Cache-Control": "no-store" });
    headers.append("Set-Cookie", setCookie(STATE_COOKIE, signed + "." + signature, 600));
    if (mode === "login") headers.append("Set-Cookie", clearCookie(TURNSTILE_COOKIE));
    return new Response(null, { status: 302, headers });
  }

  if (url.pathname === "/auth/google/callback") {
    if (!configReady(env)) return json({ error: "Google OAuth configuration is incomplete." }, 503);
    const stateCookie = cookieValue(request, STATE_COOKIE);
    const state = url.searchParams.get("state");
    if (!stateCookie || !state || url.searchParams.has("error")) return new Response("Google sign-in was cancelled or invalid.", { status: 400, headers: { "Set-Cookie": clearCookie(STATE_COOKIE) } });
    const parts = stateCookie.split(".");
    const storedState = parts[0], mode = parts[1], targetUserId = parts[2], signature = parts[3];
    const signed = [storedState, mode, targetUserId].join(".");
    if (storedState !== state || !["login", "connect"].includes(mode) || !signature || !await constantTimeEqual(signature, await hmac(signed, env.SESSION_SECRET))) {
      return new Response("Invalid OAuth state. Please try again.", { status: 400, headers: { "Set-Cookie": clearCookie(STATE_COOKIE) } });
    }
    try {
      const token = await exchangeCode(url.searchParams.get("code"), env, redirectUri);
      const infoRes = await fetch(GOOGLE_USERINFO, { headers: { Authorization: "Bearer " + token.access_token } });
      const info = await infoRes.json();
      if (!infoRes.ok || !info.sub || !info.email || info.email_verified !== true) throw new Error("Google did not return a verified email identity.");
      let userId;
      if (mode === "connect") {
        const currentUser = await sessionUser(request, env);
        if (!currentUser || currentUser.id !== targetUserId) throw new Error("Your workspace session expired. Sign in and connect the account again.");
        userId = currentUser.id;
        const owner = await env.DB.prepare("SELECT id FROM users WHERE google_sub=?").bind(info.sub).first();
        if (owner && owner.id !== userId) throw new Error("This Google identity is already the sign-in owner of another workspace.");
      } else {
        const existing = await env.DB.prepare("SELECT id FROM users WHERE google_sub=?").bind(info.sub).first();
        const emailOwner = await env.DB.prepare("SELECT id,google_sub FROM users WHERE lower(email)=?").bind(info.email.toLowerCase()).first();
        if (!existing && emailOwner && emailOwner.google_sub && !String(emailOwner.google_sub).startsWith("password:")) {
          throw new Error("This email is already linked to a different Google identity. Sign in with the linked Google account.");
        }
        userId = existing?.id || emailOwner?.id || crypto.randomUUID();
        if (emailOwner && !existing) {
          // Google confirms ownership of this email; link it to the existing account.
          await env.DB.prepare("UPDATE users SET google_sub=?,name=CASE WHEN name='' THEN ? ELSE name END,picture=CASE WHEN picture='' THEN ? ELSE picture END,updated_at=? WHERE id=?")
            .bind(info.sub, info.name || "", info.picture || "", now, userId).run();
        } else {
          await env.DB.prepare("INSERT INTO users(id,google_sub,email,name,picture,created_at,updated_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(google_sub) DO UPDATE SET email=excluded.email,name=excluded.name,picture=excluded.picture,updated_at=excluded.updated_at").bind(userId, info.sub, info.email, info.name || "", info.picture || "", now, now).run();
        }
      }
      const existingAccount = await env.DB.prepare("SELECT id,user_id,encrypted_refresh_token FROM gmail_accounts WHERE google_sub=?").bind(info.sub).first();
      if (existingAccount && existingAccount.user_id !== userId) throw new Error("This Gmail account is already connected to another workspace.");
      const legacy = mode === "login" ? await env.DB.prepare("SELECT encrypted_refresh_token FROM oauth_tokens WHERE user_id=?").bind(userId).first() : null;
      const refreshToken = token.refresh_token ? await encrypt(token.refresh_token, env) : (existingAccount?.encrypted_refresh_token || legacy?.encrypted_refresh_token);
      if (!refreshToken) throw new Error("Google did not provide offline access. Remove this app from Google Account permissions and reconnect.");
      const ownerIdentity = await env.DB.prepare("SELECT google_sub FROM users WHERE id=?").bind(userId).first();
      const accountId = existingAccount?.id || (mode === "login" || ownerIdentity?.google_sub === info.sub ? userId : crypto.randomUUID());
      const accountCount = await env.DB.prepare("SELECT COUNT(*) AS n FROM gmail_accounts WHERE user_id=?").bind(userId).first();
      const legacyPrimary = await env.DB.prepare("SELECT user_id FROM oauth_tokens WHERE user_id=?").bind(userId).first();
      const isPrimary = existingAccount ? undefined : ((mode === "login" || (!(accountCount?.n || 0) && !legacyPrimary)) ? 1 : 0);
      if (existingAccount) {
        await env.DB.prepare("UPDATE gmail_accounts SET email=?,name=?,picture=?,encrypted_access_token=?,encrypted_refresh_token=?,access_expires_at=?,scope=?,updated_at=? WHERE id=? AND user_id=?")
          .bind(info.email, info.name || "", info.picture || "", await encrypt(token.access_token, env), refreshToken, now + (token.expires_in || 3600), token.scope || "", now, accountId, userId).run();
      } else {
        await env.DB.prepare("INSERT INTO gmail_accounts(id,user_id,google_sub,email,name,picture,encrypted_access_token,encrypted_refresh_token,access_expires_at,scope,is_primary,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?, ?,?)")
          .bind(accountId, userId, info.sub, info.email, info.name || "", info.picture || "", await encrypt(token.access_token, env), refreshToken, now + (token.expires_in || 3600), token.scope || "", isPrimary, now, now).run();
      }
      if (mode === "login") {
        await env.DB.prepare("INSERT INTO workspace_settings(user_id,selected_account_id,email_milestone_notifications,updated_at) VALUES(?,?,1,?) ON CONFLICT(user_id) DO NOTHING").bind(userId, accountId, now).run();
        const session = await saveSession(userId, env, true);
        await notifySystemEmail("new_login",info.email,{signed_in_at:new Date().toISOString(),support_email:"sandeepf659@gmail.com"},env);
        const headers = new Headers({ Location: "/?connected=1", "Cache-Control": "no-store" });
        headers.append("Set-Cookie", setCookie(COOKIE, session.raw, session.ttl));
        headers.append("Set-Cookie", clearCookie(STATE_COOKIE));
        return new Response(null, { status: 302, headers });
      }
      return new Response(null, { status: 302, headers: { Location: "/?account_connected=1", "Set-Cookie": clearCookie(STATE_COOKIE), "Cache-Control": "no-store" } });
    } catch (e) {
      return new Response("Google connection failed: " + e.message, { status: 400, headers: { "Set-Cookie": clearCookie(STATE_COOKIE), "Cache-Control": "no-store" } });
    }
  }



  // Project-scoped OAuth providers. State and exchange codes are hashed and short-lived.
  if ((url.pathname === "/v1/auth/oauth/github" || url.pathname === "/v1/auth/oauth/google") && request.method === "GET") {
    const provider = url.pathname.endsWith("/github") ? "github" : "google";
    const projectId = String(url.searchParams.get("project_id") || "");
    const redirectUri = String(url.searchParams.get("redirect_uri") || "");
    const clientReady = provider === "github"
      ? Boolean(env.AUTH_GITHUB_CLIENT_ID && env.AUTH_GITHUB_CLIENT_SECRET)
      : Boolean(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET);
    if (!/^[0-9a-f-]{36}$/i.test(projectId) || !clientReady) return json({ error: provider + " Authentication is not configured." }, 503);
    let target;
    try { target = new URL(redirectUri); if (target.protocol !== "https:" || target.username || target.password || target.hash) throw new Error(); }
    catch { return json({ error: "A valid HTTPS redirect_uri is required." }, 400); }
    const allowed = await env.DB.prepare("SELECT 1 AS ok FROM auth_project_domains WHERE project_id=? AND domain=?").bind(projectId, target.hostname.toLowerCase()).first();
    const settings = await env.DB.prepare("SELECT google_enabled,github_enabled FROM auth_project_settings WHERE project_id=?").bind(projectId).first();
    if (!allowed) return json({ error: "Redirect domain is not authorized for this project." }, 403);
    if (!settings || !(provider === "github" ? settings.github_enabled : settings.google_enabled)) return json({ error: provider + " sign-in is disabled for this project." }, 403);
    const state = b64url(crypto.getRandomValues(new Uint8Array(32)));
    await env.DB.prepare("INSERT INTO auth_oauth_states(state_hash,project_id,provider,redirect_uri,created_at,expires_at) VALUES(?,?,?,?,?,?)").bind(await sha256(state), projectId, provider, redirectUri, now, now + 600).run();
    const callback = "https://sendvanta.s-d.us.ci/v1/auth/oauth/" + provider + "/callback";
    const authorize = provider === "github" ? new URL("https://github.com/login/oauth/authorize") : new URL(GOOGLE_AUTH);
    authorize.searchParams.set("client_id", provider === "github" ? env.AUTH_GITHUB_CLIENT_ID : env.GOOGLE_CLIENT_ID);
    authorize.searchParams.set("redirect_uri", callback);
    authorize.searchParams.set("state", state);
    if (provider === "github") authorize.searchParams.set("scope", "read:user user:email");
    else { authorize.searchParams.set("response_type", "code"); authorize.searchParams.set("scope", "openid email profile"); authorize.searchParams.set("prompt", "select_account"); }
    return new Response(null, { status: 302, headers: { Location: authorize.toString(), "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" } });
  }
  if ((url.pathname === "/v1/auth/oauth/github/callback" || url.pathname === "/v1/auth/oauth/google/callback") && request.method === "GET") {
    const provider = url.pathname.includes("/github/") ? "github" : "google";
    const state = String(url.searchParams.get("state") || "");
    if (url.searchParams.has("error")) return new Response(provider + " sign-in was cancelled or denied.", { status: 400, headers: { "Cache-Control": "no-store" } });
    const stateHash = await sha256(state);
    const pending = await env.DB.prepare("SELECT project_id,redirect_uri,expires_at FROM auth_oauth_states WHERE state_hash=? AND provider=? AND code_hash IS NULL").bind(stateHash, provider).first();
    if (!pending || pending.expires_at < now) return new Response("OAuth state is invalid or expired.", { status: 400, headers: { "Cache-Control": "no-store" } });
    // Claim the state before contacting the provider, preventing callback replay races.
    const claim = await env.DB.prepare("UPDATE auth_oauth_states SET code_hash='processing' WHERE state_hash=? AND provider=? AND code_hash IS NULL AND expires_at>=? RETURNING state_hash").bind(stateHash, provider, now).first();
    if (!claim) return new Response("OAuth state was already used.", { status: 409, headers: { "Cache-Control": "no-store" } });
    const providerCode = String(url.searchParams.get("code") || "");
    if (!providerCode) return new Response("OAuth authorization code is missing.", { status: 400, headers: { "Cache-Control": "no-store" } });
    let email = "", displayName = "";
    if (provider === "github") {
      if (!env.AUTH_GITHUB_CLIENT_ID || !env.AUTH_GITHUB_CLIENT_SECRET) return new Response("GitHub OAuth is not configured.", { status: 503 });
      const tr = await fetch("https://github.com/login/oauth/access_token", { method: "POST", headers: { "Accept": "application/json", "Content-Type": "application/json" }, body: JSON.stringify({ client_id: env.AUTH_GITHUB_CLIENT_ID, client_secret: env.AUTH_GITHUB_CLIENT_SECRET, code: providerCode, redirect_uri: "https://sendvanta.s-d.us.ci/v1/auth/oauth/github/callback" }) });
      const td = await tr.json();
      if (!tr.ok || !td.access_token) return new Response("GitHub token exchange failed.", { status: 502 });
      const gh = { Authorization: "Bearer " + td.access_token, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" };
      const pr = await fetch("https://api.github.com/user", { headers: gh });
      if (!pr.ok) return new Response("Could not read GitHub profile.", { status: 502 });
      const profile = await pr.json();
      const er = await fetch("https://api.github.com/user/emails", { headers: gh });
      if (!er.ok) return new Response("Could not verify GitHub email.", { status: 502 });
      const emails = await er.json();
      const primary = Array.isArray(emails) ? emails.find(e => e.primary && e.verified) : null;
      if (!primary?.email) return new Response("A verified primary email is required on your GitHub account.", { status: 403 });
      email = String(primary.email).trim().toLowerCase();
      displayName = String(profile.name || profile.login || "").slice(0, 120);
    } else {
      if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) return new Response("Google OAuth is not configured.", { status: 503 });
      const tokenResponse = await fetch(GOOGLE_TOKEN, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ code: providerCode, client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, redirect_uri: "https://sendvanta.s-d.us.ci/v1/auth/oauth/google/callback", grant_type: "authorization_code" }) });
      const tokenData = await tokenResponse.json();
      if (!tokenResponse.ok || !tokenData.access_token) return new Response("Google token exchange failed.", { status: 502 });
      const profileResponse = await fetch(GOOGLE_USERINFO, { headers: { Authorization: "Bearer " + tokenData.access_token } });
      if (!profileResponse.ok) return new Response("Could not verify Google profile.", { status: 502 });
      const profile = await profileResponse.json();
      if (profile.email_verified !== true || !profile.email) return new Response("A verified Google email is required.", { status: 403 });
      email = String(profile.email).trim().toLowerCase();
      displayName = String(profile.name || "").slice(0, 120);
    }
    let identity = await env.DB.prepare("SELECT id,email,name FROM auth_identities WHERE project_id=? AND email=?").bind(pending.project_id, email).first();
    if (!identity) {
      const id = crypto.randomUUID(), salt = b64url(crypto.getRandomValues(new Uint8Array(16)));
      const randomHash = "oauth-only$" + b64url(crypto.getRandomValues(new Uint8Array(32)));
      await env.DB.prepare("INSERT INTO auth_identities(id,project_id,email,name,password_salt,password_hash,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)").bind(id, pending.project_id, email, displayName, salt, randomHash, now, now).run();
      identity = { id, email, name: displayName };
    }
    const exchangeCode = "svc_" + b64url(crypto.getRandomValues(new Uint8Array(32)));
    await env.DB.prepare("UPDATE auth_oauth_states SET code_hash=?,identity_id=?,code_expires_at=? WHERE state_hash=? AND code_hash='processing'").bind(await sha256(exchangeCode), identity.id, now + 120, stateHash).run();
    const target = new URL(pending.redirect_uri);
    target.searchParams.set("code", exchangeCode);
    return new Response(null, { status: 302, headers: { Location: target.toString(), "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" } });
  }
  if (url.pathname === "/v1/auth/oauth/exchange" && request.method === "POST") {
    let body; try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const km = (request.headers.get("Authorization") || "").match(/^Bearer (sv_auth_[A-Za-z0-9_-]{40,})$/);
    if (!km) return json({ error: "A valid project API key is required." }, 401);
    const pk = await env.DB.prepare("SELECT k.id,k.project_id FROM auth_project_keys k WHERE k.key_hash=? AND k.revoked_at IS NULL").bind(await sha256(km[1])).first();
    if (!pk) return json({ error: "Invalid or revoked project API key." }, 401);
    let host; try { const o = new URL(request.headers.get("Origin")); if (o.protocol !== "https:") throw new Error(); host = o.hostname.toLowerCase(); }
    catch { return json({ error: "A valid HTTPS Origin is required." }, 403); }
    const allowed = await env.DB.prepare("SELECT 1 AS ok FROM auth_project_domains WHERE project_id=? AND domain=?").bind(pk.project_id, host).first();
    if (!allowed) return json({ error: "This application domain is not authorized for the project." }, 403);
    const code = String(body.code || "");
    if (!/^svc_[A-Za-z0-9_-]{40,}$/.test(code)) return json({ error: "Invalid OAuth exchange code." }, 401);
    const codeHash = await sha256(code);
    const pending = await env.DB.prepare("DELETE FROM auth_oauth_states WHERE project_id=? AND code_hash=? AND provider IN ('github','google') AND code_expires_at>=? RETURNING identity_id").bind(pk.project_id, codeHash, now).first();
    if (!pending?.identity_id) return json({ error: "OAuth exchange code is invalid, expired, or already used." }, 401);
    const identity = await env.DB.prepare("SELECT id,email,name FROM auth_identities WHERE id=? AND project_id=?").bind(pending.identity_id, pk.project_id).first();
    if (!identity) return json({ error: "Authentication identity not found." }, 401);
    const rawToken = "svs_" + b64url(crypto.getRandomValues(new Uint8Array(32))), expiresAt = now + 60 * 60 * 24 * 30;
    await env.DB.prepare("INSERT INTO auth_identity_sessions(id,project_id,identity_id,token_hash,created_at,expires_at) VALUES(?,?,?,?,?,?)").bind(crypto.randomUUID(), pk.project_id, identity.id, await sha256(rawToken), now, expiresAt).run();
    return json({ ok: true, token: rawToken, token_type: "Bearer", expires_at: expiresAt, user: { id: identity.id, email: identity.email, name: identity.name || "" } });
  }

  // Public project-scoped Email/Password Authentication API.
  if (url.pathname.startsWith("/v1/auth/")) {
    if (request.method !== "POST") {
      return json({ error:"Method not allowed.", code:"METHOD_NOT_ALLOWED" },405,{ Allow:"POST, OPTIONS" });
    }
    const authHeader = request.headers.get("Authorization") || "";
    const keyMatch = authHeader.match(/^Bearer (sv_auth_[A-Za-z0-9_-]{40,})$/);
    if (!keyMatch) return json({ error:"A valid project API key is required." },401);
    const keyHash = await sha256(keyMatch[1]);
    const projectKey = await env.DB.prepare(
      "SELECT k.id,k.project_id,p.name FROM auth_project_keys k JOIN auth_projects p ON p.id=k.project_id WHERE k.key_hash=? AND k.revoked_at IS NULL"
    ).bind(keyHash).first();
    if (!projectKey) return json({ error:"Invalid or revoked project API key." },401);
    const origin = request.headers.get("Origin");
    if (!origin) return json({ error:"Origin header is required." },403);
    let originHost;
    try { const parsedOrigin = new URL(origin); if (parsedOrigin.protocol !== "https:" && parsedOrigin.hostname !== "localhost") throw new Error(); originHost = parsedOrigin.hostname.toLowerCase(); }
    catch { return json({ error:"A valid HTTPS application origin is required." },403); }
    const allowed = await env.DB.prepare("SELECT 1 AS ok FROM auth_project_domains WHERE project_id=? AND domain=?").bind(projectKey.project_id,originHost).first();
    if (!allowed) return json({ error:"This application domain is not authorized for the project." },403);
    await env.DB.prepare("UPDATE auth_project_keys SET last_used_at=? WHERE id=?").bind(now,projectKey.id).run();
    let body = {};
    try { body = await request.json(); } catch { return json({ error:"Invalid JSON body." },400); }
    const action = url.pathname.slice("/v1/auth/".length);
    if (!["signup","login","session","logout"].includes(action)) return json({ error:"Authentication endpoint not found.", code:"NOT_FOUND" },404);
    if (action === "logout") {
      const token = String(body.token || "");
      if (!/^svs_[A-Za-z0-9_-]{40,}$/.test(token)) return json({ error:"A valid session token is required." },401);
      await env.DB.prepare("DELETE FROM auth_identity_sessions WHERE project_id=? AND token_hash=?").bind(projectKey.project_id,await sha256(token)).run();
      return json({ ok:true });
    }
    if (action === "session") {
      const token = String(body.token || "");
      if (!/^svs_[A-Za-z0-9_-]{40,}$/.test(token)) return json({ error:"A valid session token is required." },401);
      const session = await env.DB.prepare("SELECT i.id,i.email,i.name,s.expires_at FROM auth_identity_sessions s JOIN auth_identities i ON i.id=s.identity_id AND i.project_id=s.project_id WHERE s.project_id=? AND s.token_hash=? AND s.expires_at>?").bind(projectKey.project_id,await sha256(token),now).first();
      if (!session) return json({ error:"Session is invalid or expired." },401);
      return json({ user:{ id:session.id,email:session.email,name:session.name || "" },expires_at:session.expires_at });
    }
    if (action !== "signup" && action !== "login") return json({ error:"Authentication endpoint not found.", code:"NOT_FOUND" },404);
    const settings = await env.DB.prepare("SELECT email_password_enabled FROM auth_project_settings WHERE project_id=?").bind(projectKey.project_id).first();
    if (!settings || !settings.email_password_enabled) return json({ error:"Email/Password sign-in is disabled for this project." },403);
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (!/^[^\\s@<>]+@[^\\s@<>]+\\.[^\\s@<>]+$/.test(email) || email.length > 254) return json({ error:"Enter a valid email address." },400);
    if (password.length < 8 || password.length > 128) return json({ error:"Password must be 8 to 128 characters." },400);
    const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
    if (!(await consumeAuthLimit(env,"project-auth-ip:"+projectKey.project_id+":"+await sha256(clientIp),60,900))
      || !(await consumeAuthLimit(env,"project-auth:"+projectKey.project_id+":"+email,10,900))) {
      return json({ error:"Too many authentication attempts. Try again later.",code:"RATE_LIMITED" },429);
    }
    let identity = await env.DB.prepare("SELECT id,email,name,password_salt,password_hash,created_at FROM auth_identities WHERE project_id=? AND email=?").bind(projectKey.project_id,email).first();
    if (action === "signup") {
      if (identity) return json({ error:"An account with this email already exists." },409);
      const id = crypto.randomUUID(), salt = b64url(crypto.getRandomValues(new Uint8Array(16)));
      const passwordHash = await hashPassword(password,fromB64url(salt));
      const name = String(body.name || "").trim().slice(0,120);
      await env.DB.prepare("INSERT INTO auth_identities(id,project_id,email,name,password_salt,password_hash,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)").bind(id,projectKey.project_id,email,name,salt,passwordHash,now,now).run();
      identity = { id,email,name,created_at:now };
    } else {
      if (!identity || !identity.password_hash || !(await verifyPassword(password,identity.password_salt,identity.password_hash))) return json({ error:"Email or password is incorrect." },401);
    }
    const rawToken = "svs_"+b64url(crypto.getRandomValues(new Uint8Array(32)));
    const expiresAt = now + 60*60*24*30;
    await env.DB.prepare("INSERT INTO auth_identity_sessions(id,project_id,identity_id,token_hash,created_at,expires_at) VALUES(?,?,?,?,?,?)").bind(crypto.randomUUID(),projectKey.project_id,identity.id,await sha256(rawToken),now,expiresAt).run();
    return json({ ok:true, token:rawToken, token_type:"Bearer", expires_at:expiresAt, user:{ id:identity.id,email:identity.email,name:identity.name || "" } },action==="signup"?201:200);
  }


  // Project-scoped Authentication management. Every operation is scoped to
  // the signed-in owner; project secrets are stored only as SHA-256 hashes.
  if (url.pathname === "/api/auth/projects" && request.method === "GET") {
    const user = await sessionUser(request, env);
    if (!user) return json({ error: "Sign in required." }, 401);
    const rows = await env.DB.prepare(
      "SELECT p.id,p.name,p.created_at,p.updated_at,s.google_enabled,s.email_password_enabled,s.github_enabled " +
      "FROM auth_projects p LEFT JOIN auth_project_settings s ON s.project_id=p.id " +
      "WHERE p.user_id=? ORDER BY p.created_at DESC"
    ).bind(user.id).all();
    return json({ projects: rows.results || [] });
  }
  if (url.pathname === "/api/auth/projects" && request.method === "POST") {
    const user = await sessionUser(request, env);
    if (!user) return json({ error: "Sign in required." }, 401);
    let body; try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const name = String(body.name || "").trim();
    if (!name || name.length > 80) return json({ error: "Project name must be between 1 and 80 characters." }, 400);
    const total = await env.DB.prepare("SELECT COUNT(*) AS n FROM auth_projects WHERE user_id=?").bind(user.id).first();
    if (Number(total?.n || 0) >= 50) return json({ error: "A maximum of 50 projects is allowed per account." }, 409);
    const id = crypto.randomUUID();
    await env.DB.prepare("INSERT INTO auth_projects(id,user_id,name,created_at,updated_at) VALUES(?,?,?,?,?)").bind(id,user.id,name,now,now).run();
    await env.DB.prepare("INSERT INTO auth_project_settings(project_id,google_enabled,email_password_enabled,github_enabled,updated_at) VALUES(?,0,1,0,?)").bind(id,now).run();
    return json({ ok: true, project: { id, name, created_at: now, google_enabled: 0, email_password_enabled: 1, github_enabled: 0 } }, 201);
  }
  const projectMatch = url.pathname.match(/^\/api\/auth\/projects\/([0-9a-f-]{36})(?:\/(settings|domains|domains\/([^/]+)|keys|keys\/([0-9a-f-]{36})))?$/i);
  if (projectMatch) {
    const user = await sessionUser(request, env);
    if (!user) return json({ error: "Sign in required." }, 401);
    const projectId = projectMatch[1], action = projectMatch[2] || "";
    const project = await env.DB.prepare("SELECT id,name,created_at,updated_at FROM auth_projects WHERE id=? AND user_id=?").bind(projectId,user.id).first();
    if (!project) return json({ error: "Project not found." }, 404);
    if (!action && request.method === "GET") {
      const settings = await env.DB.prepare("SELECT google_enabled,email_password_enabled,github_enabled FROM auth_project_settings WHERE project_id=?").bind(projectId).first();
      const domains = await env.DB.prepare("SELECT id,domain,created_at FROM auth_project_domains WHERE project_id=? ORDER BY domain").bind(projectId).all();
      const keys = await env.DB.prepare("SELECT id,name,key_prefix,created_at,last_used_at,revoked_at FROM auth_project_keys WHERE project_id=? ORDER BY created_at DESC").bind(projectId).all();
      return json({ project, settings: settings || { google_enabled:0,email_password_enabled:1,github_enabled:0 }, domains: domains.results || [], keys: keys.results || [] });
    }
    if (action === "settings" && request.method === "PATCH") {
      let body; try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
      const values = ["google_enabled","email_password_enabled","github_enabled"].map(k => body[k] === undefined ? null : (body[k] === true || body[k] === 1 ? 1 : body[k] === false || body[k] === 0 ? 0 : -1));
      if (values.includes(-1) || values.every(v => v === null)) return json({ error: "Provide valid boolean provider settings." }, 400);
      const current = await env.DB.prepare("SELECT google_enabled,email_password_enabled,github_enabled FROM auth_project_settings WHERE project_id=?").bind(projectId).first() || { google_enabled:0,email_password_enabled:1,github_enabled:0 };
      const next = values.map((v,i) => v === null ? [current.google_enabled,current.email_password_enabled,current.github_enabled][i] : v);
      await env.DB.prepare("INSERT INTO auth_project_settings(project_id,google_enabled,email_password_enabled,github_enabled,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(project_id) DO UPDATE SET google_enabled=excluded.google_enabled,email_password_enabled=excluded.email_password_enabled,github_enabled=excluded.github_enabled,updated_at=excluded.updated_at").bind(projectId,...next,now).run();
      return json({ ok:true, settings:{ google_enabled:next[0],email_password_enabled:next[1],github_enabled:next[2] } });
    }
    if (action === "domains" && request.method === "POST") {
      let body; try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
      let domain = String(body.domain || "").trim().toLowerCase();
      try {
        if (domain.includes("://") || domain.includes("/") || domain.includes("*")) throw new Error();
        const parsed = new URL("https://" + domain);
        if (!parsed.hostname.includes(".") || parsed.hostname.length > 253 || parsed.hostname.includes("..")) throw new Error();
        domain = parsed.hostname;
      } catch { return json({ error: "Enter a valid hostname only, for example app.example.com." }, 400); }
      const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM auth_project_domains WHERE project_id=?").bind(projectId).first();
      if (Number(count?.n || 0) >= 50) return json({ error: "A maximum of 50 authorized domains is allowed per project." }, 409);
      const id = crypto.randomUUID();
      try { await env.DB.prepare("INSERT INTO auth_project_domains(id,project_id,domain,created_at) VALUES(?,?,?,?)").bind(id,projectId,domain,now).run(); }
      catch { return json({ error: "That domain is already authorized." }, 409); }
      return json({ ok:true, domain:{ id,domain,created_at:now } },201);
    }
    if (action.startsWith("domains/") && request.method === "DELETE") {
      const domainId = decodeURIComponent(projectMatch[3] || "");
      const result = await env.DB.prepare("DELETE FROM auth_project_domains WHERE id=? AND project_id=?").bind(domainId,projectId).run();
      if (!result.meta?.changes) return json({ error: "Authorized domain not found." },404);
      return json({ ok:true });
    }
    if (action === "keys" && request.method === "POST") {
      let body; try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." },400); }
      const name = String(body.name || "").trim();
      if (!name || name.length > 80) return json({ error: "API key name must be between 1 and 80 characters." },400);
      const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM auth_project_keys WHERE project_id=? AND revoked_at IS NULL").bind(projectId).first();
      if (Number(count?.n || 0) >= 20) return json({ error: "A maximum of 20 active API keys is allowed per project." },409);
      const secret = "sv_auth_" + b64url(crypto.getRandomValues(new Uint8Array(32)));
      const id = crypto.randomUUID(), prefix = secret.slice(0,17);
      await env.DB.prepare("INSERT INTO auth_project_keys(id,project_id,name,key_prefix,key_hash,created_at) VALUES(?,?,?,?,?,?)").bind(id,projectId,name,prefix,await sha256(secret),now).run();
      return json({ ok:true,key:{ id,name,key_prefix:prefix,created_at:now },secret },201);
    }
    if (action === "keys" && request.method === "GET") {
      const keys = await env.DB.prepare("SELECT id,name,key_prefix,created_at,last_used_at,revoked_at FROM auth_project_keys WHERE project_id=? ORDER BY created_at DESC").bind(projectId).all();
      return json({ keys:keys.results || [] });
    }
    if (action.startsWith("keys/") && request.method === "DELETE") {
      const keyId = projectMatch[4];
      const result = await env.DB.prepare("UPDATE auth_project_keys SET revoked_at=? WHERE id=? AND project_id=? AND revoked_at IS NULL").bind(now,keyId,projectId).run();
      if (!result.meta?.changes) return json({ error: "Active project API key not found." },404);
      return json({ ok:true });
    }
    return json({ error:"Method not allowed." },405,{ Allow:"GET, POST, PATCH, DELETE" });
  }

  if (url.pathname === "/api/me" && request.method === "GET") {
    const user = await sessionUser(request, env);
    if (!user) return json({ user: null });
    const accounts = await accountRows(user, env);
    return json({ user, connected: accounts.length > 0, account_count: accounts.length });
  }

  if (url.pathname === "/api/accounts" && request.method === "GET") {
    const user = await sessionUser(request, env);
    if (!user) return json({ error: "Sign in required." }, 401);
    return json({ accounts: await accountRows(user, env) });
  }

  if (url.pathname === "/api/accounts/select" && request.method === "POST") {
    const user = await sessionUser(request, env);
    if (!user) return json({ error: "Sign in required." }, 401);
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const accountId = String(body.account_id || "");
    const accounts = await accountRows(user, env);
    if (!accounts.some(a => a.id === accountId)) return json({ error: "That Gmail account is not connected to this workspace." }, 404);
    await env.DB.prepare("INSERT INTO workspace_settings(user_id,selected_account_id,email_milestone_notifications,updated_at) VALUES(?,?,1,?) ON CONFLICT(user_id) DO UPDATE SET selected_account_id=excluded.selected_account_id,updated_at=excluded.updated_at").bind(user.id, accountId, now).run();
    return json({ ok: true, selected_account_id: accountId });
  }

  if (url.pathname === "/api/accounts/disconnect" && request.method === "POST") {
    const user = await sessionUser(request, env);
    if (!user) return json({ error: "Sign in required." }, 401);
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const accountId = String(body.account_id || "");
    const accounts = await accountRows(user, env);
    if (!accounts.some(a => a.id === accountId)) return json({ error: "Account not found." }, 404);
    if (accounts.length <= 1) return json({ error: "Connect another Gmail account before disconnecting your only sending account." }, 409);
    if (accountId === user.id) await env.DB.prepare("DELETE FROM oauth_tokens WHERE user_id=?").bind(user.id).run();
    await env.DB.prepare("DELETE FROM gmail_accounts WHERE id=? AND user_id=?").bind(accountId, user.id).run();
    const remaining = await accountRows(user, env);
    const settings = await env.DB.prepare("SELECT selected_account_id FROM workspace_settings WHERE user_id=?").bind(user.id).first();
    if (settings?.selected_account_id === accountId) {
      await env.DB.prepare("UPDATE workspace_settings SET selected_account_id=?,updated_at=? WHERE user_id=?").bind(remaining[0].id, now, user.id).run();
    }
    return json({ ok: true, accounts: remaining });
  }

  if (url.pathname === "/api/settings" && request.method === "GET") {
    const user = await sessionUser(request, env);
    if (!user) return json({ error: "Sign in required." }, 401);
    const settings = await env.DB.prepare("SELECT selected_account_id,email_milestone_notifications FROM workspace_settings WHERE user_id=?").bind(user.id).first();
    return json({ settings: settings || { selected_account_id: null, email_milestone_notifications: 1 } });
  }

  if (url.pathname === "/api/settings" && request.method === "POST") {
    const user = await sessionUser(request, env);
    if (!user) return json({ error: "Sign in required." }, 401);
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const accounts = await accountRows(user, env);
    const selected = body.selected_account_id === undefined ? null : String(body.selected_account_id);
    if (selected && !accounts.some(a => a.id === selected)) return json({ error: "Selected Gmail account is not connected." }, 400);
    const notify = body.email_milestone_notifications === false ? 0 : 1;
    await env.DB.prepare("INSERT INTO workspace_settings(user_id,selected_account_id,email_milestone_notifications,updated_at) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET selected_account_id=COALESCE(excluded.selected_account_id,workspace_settings.selected_account_id),email_milestone_notifications=excluded.email_milestone_notifications,updated_at=excluded.updated_at")
      .bind(user.id, selected, notify, now).run();
    return json({ ok: true });
  }

  if (url.pathname === "/api/notifications" && request.method === "GET") {
    const user = await sessionUser(request, env);
    if (!user) return json({ error: "Sign in required." }, 401);
    const rows = await env.DB.prepare("SELECT id,account_id,kind,title,message,threshold_count,is_read,created_at FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 50").bind(user.id).all();
    const unread = await env.DB.prepare("SELECT COUNT(*) AS n FROM notifications WHERE user_id=? AND is_read=0").bind(user.id).first();
    return json({ notifications: rows.results || [], unread: unread?.n || 0 });
  }

  if (url.pathname === "/api/notifications/read" && request.method === "POST") {
    const user = await sessionUser(request, env);
    if (!user) return json({ error: "Sign in required." }, 401);
    let body = {};
    try { body = await request.json(); } catch {}
    if (body.id) await env.DB.prepare("UPDATE notifications SET is_read=1 WHERE id=? AND user_id=?").bind(String(body.id), user.id).run();
    else await env.DB.prepare("UPDATE notifications SET is_read=1 WHERE user_id=?").bind(user.id).run();
    return json({ ok: true });
  }


  if (url.pathname === "/api/keys" && request.method === "GET") {
    const user=await sessionUser(request,env); if(!user)return json({error:"Sign in required."},401);
    const rows=await env.DB.prepare("SELECT id,name,key_prefix,last_used_at,revoked_at,created_at FROM api_keys WHERE user_id=? ORDER BY created_at DESC").bind(user.id).all();
    return json({keys:rows.results||[]});
  }
  if (url.pathname === "/api/keys" && request.method === "POST") {
    const user=await sessionUser(request,env); if(!user)return json({error:"Sign in required."},401);
    let body; try{body=await request.json()}catch{return json({error:"Invalid JSON body."},400)}
    const name=String(body.name||"").trim().slice(0,80); if(!name)return json({error:"Enter a name for this API key."},400);
    const raw="sv_live_"+b64url(crypto.getRandomValues(new Uint8Array(32)));
    const id=crypto.randomUUID(), prefix=raw.slice(0,16);
    await env.DB.prepare("INSERT INTO api_keys(id,user_id,name,key_prefix,key_hash,created_at) VALUES(?,?,?,?,?,?)").bind(id,user.id,name,prefix,await sha256(raw),now).run();
    await notifySystemEmail("api_key_created",user.email,{key_name:name,dashboard_url:env.APP_BASE_URL||"https://sendvanta.s-d.us.ci"},env);
    return json({ok:true,key:{id,name,prefix,created_at:now},secret:raw},201);
  }
  if (url.pathname.startsWith("/api/keys/") && request.method === "DELETE") {
    const user=await sessionUser(request,env); if(!user)return json({error:"Sign in required."},401);
    const id=url.pathname.split("/").pop();
    const result=await env.DB.prepare("UPDATE api_keys SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL").bind(now,id,user.id).run();
    if(!result.meta?.changes)return json({error:"Active API key not found."},404);
    return json({ok:true});
  }

  if (url.pathname === "/api/templates" && request.method === "GET") {
    const user=await sessionUser(request,env);if(!user)return json({error:"Sign in required."},401);
    const rows=await env.DB.prepare("SELECT id,name,subject,body,created_at,updated_at FROM email_templates WHERE user_id=? ORDER BY updated_at DESC").bind(user.id).all();
    const system=await env.DB.prepare("SELECT template_key,name,subject,text_body AS body,variables_json FROM system_email_templates ORDER BY name").all();
    return json({templates:rows.results||[],system_templates:system.results||[]});
  }
  if (url.pathname === "/api/templates" && request.method === "POST") {
    const user=await sessionUser(request,env);if(!user)return json({error:"Sign in required."},401);
    let body;try{body=await request.json()}catch{return json({error:"Invalid JSON body."},400)}
    const id=String(body.id||crypto.randomUUID()),name=String(body.name||"").trim(),subject=String(body.subject||"").trim(),content=String(body.body||"");
    if(!name||!subject||!content||name.length>100||subject.length>200||content.length>20000||/[\r\n]/.test(subject))return json({error:"Enter a name, subject and message within the allowed lengths."},400);
    const existing=await env.DB.prepare("SELECT id FROM email_templates WHERE id=? AND user_id=?").bind(id,user.id).first();
    if(existing)await env.DB.prepare("UPDATE email_templates SET name=?,subject=?,body=?,updated_at=? WHERE id=? AND user_id=?").bind(name,subject,content,now,id,user.id).run();
    else await env.DB.prepare("INSERT INTO email_templates(id,user_id,name,subject,body,created_at,updated_at) VALUES(?,?,?,?,?,?,?)").bind(id,user.id,name,subject,content,now,now).run();
    return json({ok:true,id});
  }
  if (url.pathname.startsWith("/api/templates/") && request.method === "DELETE") {
    const user=await sessionUser(request,env);if(!user)return json({error:"Sign in required."},401);
    const id=url.pathname.split("/").pop();await env.DB.prepare("DELETE FROM email_templates WHERE id=? AND user_id=?").bind(id,user.id).run();return json({ok:true});
  }

  if (url.pathname === "/api/contacts" && request.method === "GET") {
    const user=await sessionUser(request,env);if(!user)return json({error:"Sign in required."},401);
    const rows=await env.DB.prepare("SELECT id,email,name,consent_status,source,created_at FROM contacts WHERE user_id=? ORDER BY created_at DESC LIMIT 500").bind(user.id).all();
    return json({contacts:rows.results||[]});
  }
  if (url.pathname === "/api/contacts" && request.method === "POST") {
    const user=await sessionUser(request,env);if(!user)return json({error:"Sign in required."},401);
    let body;try{body=await request.json()}catch{return json({error:"Invalid JSON body."},400)}
    const email=String(body.email||"").trim().toLowerCase(),name=String(body.name||"").trim().slice(0,120),consent=["unknown","subscribed","unsubscribed"].includes(body.consent_status)?body.consent_status:"unknown";
    if(!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(email)||email.length>254)return json({error:"Enter a valid email address."},400);
    const id=crypto.randomUUID();
    await env.DB.prepare("INSERT INTO contacts(id,user_id,email,name,consent_status,source,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(user_id,email) DO UPDATE SET name=excluded.name,consent_status=excluded.consent_status,updated_at=excluded.updated_at").bind(id,user.id,email,name,consent,"dashboard",now,now).run();
    return json({ok:true});
  }
  if (url.pathname.startsWith("/api/contacts/") && request.method === "DELETE") {
    const user=await sessionUser(request,env);if(!user)return json({error:"Sign in required."},401);
    await env.DB.prepare("DELETE FROM contacts WHERE id=? AND user_id=?").bind(url.pathname.split("/").pop(),user.id).run();return json({ok:true});
  }

  if (url.pathname === "/api/system-templates" && request.method === "GET") {
    const user = await sessionUser(request, env); if (!user) return json({error:"Sign in required."},401);
    const rows = await env.DB.prepare("SELECT template_key,name,subject,text_body,html_body,variables_json FROM system_email_templates ORDER BY name").all();
    return json({templates:rows.results||[]});
  }
  if (url.pathname === "/api/send-template" && request.method === "POST") {
    const user = await sessionUser(request, env); if (!user) return json({error:"Sign in required."},401);
    let body; try { body = await request.json(); } catch { return json({error:"Invalid JSON body."},400); }
    if (Object.prototype.hasOwnProperty.call(body,"from") || Object.prototype.hasOwnProperty.call(body,"from_email")) return json({error:"Custom From is not supported. Email is sent from the selected Gmail mailbox."},400);
    const to = String(body.to||"").trim();
    if (!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(to) || /[\r\n]/.test(to)) return json({error:"Enter a valid recipient email."},400);
    let template; try { template = await getTemplateForUser(env,user,body); } catch(e) { return json({error:e.message},404); }
    if (!template) return json({error:"Choose a Sendvanta template."},400);
    const variables = body.variables && typeof body.variables === "object" && !Array.isArray(body.variables) ? body.variables : {};
    let subject,message,htmlMessage;
    try {
      subject = renderTemplateString(template.subject,variables).trim();
      message = renderTemplateString(template.text_body || "",variables).trim();
      htmlMessage = template.html_body ? renderTemplateString(template.html_body,variables,true) : null;
    } catch(e) { return json({error:e.message},400); }
    if (!subject || /[\r\n]/.test(subject) || subject.length>200 || (!message && !htmlMessage) || message.length>20000) return json({error:"Template content is invalid after rendering."},400);
    const accounts=await accountRows(user,env),settings=await env.DB.prepare("SELECT selected_account_id FROM workspace_settings WHERE user_id=?").bind(user.id).first();
    const accountId=String(body.account_id||settings?.selected_account_id||accounts.find(a=>a.is_primary)?.id||accounts[0]?.id||"");
    if(!accounts.some(a=>a.id===accountId))return json({error:"Connect and select a Gmail mailbox first."},409);
    try { return json({ok:true,data:await sendGmailMessage({user,accountId,to,subject,message,htmlMessage},env,now)}); }
    catch(e) { return json({error:e.message,code:e.code||"SEND_FAILED"},e.code==="ACCOUNT_LIMIT_REACHED"?429:502); }
  }
  if (url.pathname === "/v1/emails" && request.method !== "POST") {
    return json({ error: "Method not allowed. Use POST /v1/emails.", code: "METHOD_NOT_ALLOWED" }, 405, { Allow: "POST, OPTIONS" });
  }
  if (url.pathname === "/v1/emails" && request.method === "POST") {
    const user=await apiKeyUser(request,env);if(!user)return json({error:"A valid Sendvanta Bearer API key is required."},401);
    let body;try{body=await request.json()}catch{return json({error:"Invalid JSON body."},400)}
    if(Object.prototype.hasOwnProperty.call(body,"from")||Object.prototype.hasOwnProperty.call(body,"from_email"))return json({error:"Custom From is not supported. Email is sent from the selected Gmail mailbox."},400);
    const to=String(body.to||"").trim();
    if(!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(to)||/[\r\n]/.test(to))return json({error:"Provide a valid recipient email."},400);
    let template=null;
    if(body.template_key||body.template_id){try{template=await getTemplateForUser(env,user,body)}catch(e){return json({error:e.message},404)}}
    const variables=body.variables&&typeof body.variables==="object"&&!Array.isArray(body.variables)?body.variables:{};
    let subject,message,htmlMessage;
    try {
      subject=template?renderTemplateString(template.subject,variables).trim():String(body.subject||"").trim();
      message=template?renderTemplateString(template.text_body||"",variables).trim():String(body.text||body.body||"").trim();
      htmlMessage=template?.html_body?renderTemplateString(template.html_body,variables,true):null;
    } catch(e) { return json({error:e.message},400); }
    if(!subject||/[\r\n]/.test(subject)||(!message&&!htmlMessage)||subject.length>200||message.length>20000)return json({error:"Provide valid subject and text, or a valid template_key/template_id with variables."},400);
    const accounts=await accountRows(user,env),settings=await env.DB.prepare("SELECT selected_account_id FROM workspace_settings WHERE user_id=?").bind(user.id).first();
    const accountId=String(body.account_id||settings?.selected_account_id||accounts.find(a=>a.is_primary)?.id||accounts[0]?.id||"");
    if(!accounts.some(a=>a.id===accountId))return json({error:"Connect and select a Gmail mailbox first."},409);
    try{return json({data:await sendGmailMessage({user,accountId,to,subject,message,htmlMessage},env,now)},200)}
    catch(e){return json({error:e.message,code:e.code||"SEND_FAILED"},e.code==="ACCOUNT_LIMIT_REACHED"?429:502)}
  }

  if (url.pathname === "/api/logout" && request.method === "POST") {
    const raw = cookieValue(request, COOKIE);
    if (raw) await env.DB.prepare("DELETE FROM sessions WHERE id_hash=?").bind(await sha256(raw)).run();
    return json({ ok: true }, 200, { "Set-Cookie": clearCookie(COOKIE) });
  }

  if (url.pathname === "/api/logs" && request.method === "GET") {
    const user = await sessionUser(request, env);
    if (!user) return json({ error: "Sign in required." }, 401);
    const rows = await env.DB.prepare("SELECT l.id,l.recipient,l.subject,l.status,l.error,l.created_at,l.account_id,COALESCE(a.email,u.email) AS sender_mailbox FROM email_logs l LEFT JOIN gmail_accounts a ON a.id=l.account_id AND a.user_id=l.user_id LEFT JOIN users u ON u.id=l.user_id WHERE l.user_id=? ORDER BY l.created_at DESC LIMIT 100").bind(user.id).all();
    return json({ logs: rows.results || [] });
  }

  if (url.pathname === "/api/test-email" && request.method === "POST") {
    const user = await sessionUser(request, env);
    if (!user) return json({ error: "Sign in required." }, 401);
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    if (Object.prototype.hasOwnProperty.call(body, "from") || Object.prototype.hasOwnProperty.call(body, "from_email")) return json({ error: "Custom From is not supported. Email is sent from the selected Gmail mailbox." }, 400);
    const to = String(body.to || "").trim();
    const subject = String(body.subject || "").trim();
    const message = String(body.body || "").trim();
    if (!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(to) || /[\r\n]/.test(to) || !subject || /[\r\n]/.test(subject) || !message || subject.length > 200 || message.length > 20000) return json({ error: "Enter a valid recipient, subject (max 200 chars) and message (max 20,000 chars)." }, 400);
    const accounts = await accountRows(user, env);
    const settings = await env.DB.prepare("SELECT selected_account_id FROM workspace_settings WHERE user_id=?").bind(user.id).first();
    const accountId = String(body.account_id || settings?.selected_account_id || accounts.find(a => a.is_primary)?.id || accounts[0]?.id || "");
    if (!accounts.some(account => account.id === accountId)) return json({ error: "Connect and select a Gmail account first.", connect_account: true }, 409);
    try {
      const data = await sendGmailMessage({ user, accountId, to, subject, message, htmlMessage: null }, env, now);
      return json({ ok: true, ...data });
    } catch (error) {
      return json({ error: error.message, code: error.code || "SEND_FAILED" }, error.code === "ACCOUNT_LIMIT_REACHED" ? 429 : 502);
    }
  }

  if (url.pathname.startsWith("/api/")) return json({ error: "API endpoint not found." }, 404);
  if ((url.pathname === "/" || url.pathname === "/index.html") && !(await sessionUser(request, env))) return new Response(null, { status: 302, headers: { Location: "/login", "Cache-Control": "no-store" } });
  if (url.pathname === "/reset-password") return env.ASSETS.fetch(new Request(new URL("/reset-password.html", url)));
  if (url.pathname === "/verify-email") return env.ASSETS.fetch(new Request(new URL("/verify-email.html", url)));
  return env.ASSETS.fetch(request);
}
export default { async fetch(request, env) {
  const requestUrl = new URL(request.url);
  const routePath = requestUrl.pathname.replace(/\/+$/, "") || "/";
  const isEmailsApi = routePath === "/v1/emails";
  const isDatabaseApi = routePath.startsWith("/v1/database/");
  const isProjectAuthApi = routePath.startsWith("/v1/auth/");
  const corsHeaders = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
  if ((isEmailsApi || isProjectAuthApi || isDatabaseApi) && request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders });
  }
  let db;
  try {
    db = createTursoDb(env);
    const normalizedRequest = routePath !== requestUrl.pathname
      ? new Request(new URL(routePath + requestUrl.search, requestUrl), request)
      : request;
    const response = await handle(normalizedRequest, { ...env, DB: db });
    if (isEmailsApi || isProjectAuthApi || isDatabaseApi) {
      const headers = new Headers(response.headers);
      const appliedCors = (isProjectAuthApi || isDatabaseApi) ? { ...corsHeaders, "Access-Control-Allow-Origin": request.headers.get("Origin") || "null" } : corsHeaders;
      for (const [name, value] of Object.entries(appliedCors)) headers.set(name, value);
      if (!headers.has("Content-Type")) headers.set("Content-Type", "application/json; charset=utf-8");
      return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
    }
    return response;
  } catch (error) {
    console.error("request_failed", { message: error?.message || "unknown", path: requestUrl.pathname });
    const response = json({ error: "Internal server error.", code: "INTERNAL_ERROR" }, 500);
    if (isEmailsApi || isProjectAuthApi || isDatabaseApi) {
      const headers = new Headers(response.headers);
      const appliedCors = (isProjectAuthApi || isDatabaseApi) ? { ...corsHeaders, "Access-Control-Allow-Origin": request.headers.get("Origin") || "null" } : corsHeaders;
      for (const [name, value] of Object.entries(appliedCors)) headers.set(name, value);
      return new Response(response.body, { status: 500, headers });
    }
    return response;
  } finally {
    db?.close();
  }
} };


// Internal container host for the Rust Sandeep Database API.
export class SandeepDatabaseContainer extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.starting = null;
    this.tokenPromise = null;
  }

  async getInternalToken() {
    this.tokenPromise ??= (async () => {
      let token = await this.ctx.storage.get("internal_api_token");
      if (!token) {
        token = Array.from(crypto.getRandomValues(new Uint8Array(32)), byte => byte.toString(16).padStart(2, "0")).join("");
        await this.ctx.storage.put("internal_api_token", token);
      }
      return token;
    })().catch(error => {
      this.tokenPromise = null;
      throw error;
    });
    return this.tokenPromise;
  }

  async startAndWaitForPort() {
    const container = this.ctx.container;
    if (!container) throw new Error("Sandeep Database container binding is unavailable.");
    const token = await this.getInternalToken();
    if (!container.running) {
      container.start({
        image: container.images.base,
        instance: "lite",
        enableInternet: false,
        env: { SDB_API_TOKEN: token }
      });
    }
    const port = container.getTcpPort(8787);
    for (let attempt = 0; attempt < 60; attempt++) {
      try {
        const response = await port.fetch("http://container/health", { signal: AbortSignal.timeout(1000) });
        await response.body?.cancel();
        if (response.ok) return;
      } catch {
        // Container startup is asynchronous; retry readiness checks.
      }
      await new Promise(resolve => setTimeout(resolve, 250));
    }
    throw new Error("Sandeep Database container did not become ready on port 8787.");
  }

  async fetch(request) {
    this.starting ??= this.startAndWaitForPort().finally(() => { this.starting = null; });
    await this.starting;
    const url = new URL(request.url);
    url.protocol = "http:";
    url.hostname = "container";
    url.port = "8787";
    const headers = new Headers(request.headers);
    headers.set("Authorization", "Bearer " + await this.getInternalToken());
    const init = { method: request.method, headers, redirect: request.redirect };
    if (request.method !== "GET" && request.method !== "HEAD") init.body = request.body;
    const forwarded = new Request(url, init);
    return this.ctx.container.getTcpPort(8787).fetch(forwarded);
  }
}
