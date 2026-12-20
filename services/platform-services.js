const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } });
const enc = s => encodeURIComponent(s);
const validName = s => typeof s === "string" && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/.test(s);
async function userTablePrefix(userId) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(userId)));
  let binary = "";
  for (const byte of digest) binary += String.fromCharCode(byte);
  const encoded = btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  return "u_" + encoded.slice(0, 12).replace(/[^A-Za-z0-9]/g, "x") + "_";
}
async function sdb(env, path, init = {}) {
  if (!env.SANDEEP_DB) throw new Error("Sandeep Database Durable Object binding is unavailable. Deploy the Sendvanta Worker with its SQLite database migration.");
  const stub = env.SANDEEP_DB.get(env.SANDEEP_DB.idFromName("sendvanta-primary"));
  const response = await stub.fetch(new Request("http://sandeep-database" + path, init));
  if (!response.ok) {
    const body = await response.text();
    if (response.status === 404) return null;
    throw new Error("Sandeep Database returned " + response.status + ": " + body.slice(0, 180));
  }
  if (response.status === 204) return true;
  return response.json();
}

const metaKey = (user, suffix) => "sendvanta:storage:" + user + ":" + suffix;
async function readMeta(env, key) { const row = await sdb(env, "/v1/kv/" + enc(key)); if (!row) return null; try { return JSON.parse(row.value); } catch { return null; } }
async function writeMeta(env, key, value) { await sdb(env, "/v1/kv/" + enc(key), { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ value: JSON.stringify(value) }) }); }
async function telegram(env, method, body) {
  if (!env.TELEGRAM_BOT_TOKEN) throw new Error("Telegram storage is not configured. Set TELEGRAM_BOT_TOKEN.");
  const r = await fetch("https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN + "/" + method, body);
  const d = await r.json();
  if (!r.ok || !d.ok) throw new Error(d.description || "Telegram request failed");
  return d.result;
}
async function storageCredentialUser(request, env) {
  const apiKey = request.headers.get('X-Storage-API-Key') || '';
  const secret = request.headers.get('X-Storage-Secret') || '';
  if (!apiKey || !secret || !/^sst_live_[A-Za-z0-9_-]{32,}$/.test(apiKey)) return null;
  const row = await readMeta(env, 'sendvanta:storage:credential:' + apiKey);
  if (!row || row.revoked || !row.user_id || !row.secret_hash) return null;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret)));
  const hash = btoa(String.fromCharCode(...digest)).replace(/=/g, '').replace(/\\+/g, '-').replace(/\\//g, '_');
  if (hash !== row.secret_hash) return null;
  return { id: row.user_id };
}
async function handleStorage(request, env, user, url) {
  if (!user) user = await storageCredentialUser(request, env);
  if (!user) return json({ error: 'Sign in or provide valid X-Storage-API-Key and X-Storage-Secret headers.' }, 401);
  const prefix = "/api/platform/storage";
  const parts = url.pathname.slice(prefix.length).split("/").filter(Boolean).map(decodeURIComponent);
  try {
    if (parts.length === 1 && parts[0] === 'keys' && request.method === 'GET') {
      const all = await sdb(env, '/v1/kv?prefix=' + enc('sendvanta:storage:' + user.id + ':credential:'));
      const start = 'sendvanta:storage:' + user.id + ':credential:';
      const keys = (all || []).filter(x => x.key.startsWith(start)).map(x => { try { const k = JSON.parse(x.value); return { id: k.id, name: k.name, api_key: k.api_key, created_at: k.created_at, revoked: !!k.revoked }; } catch { return null; } }).filter(Boolean);
      return json({ keys });
    }
    if (parts.length === 1 && parts[0] === 'keys' && request.method === 'POST') {
      let body = {}; try { body = await request.json(); } catch { return json({ error: 'Invalid JSON body.' }, 400); }
      const name = String(body.name || 'Storage API key').trim().slice(0, 80) || 'Storage API key';
      const apiKey = 'sst_live_' + btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/=/g, '').replace(/\\+/g, '-').replace(/\\//g, '_');
      const secret = 'sssec_live_' + btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(48)))).replace(/=/g, '').replace(/\\+/g, '-').replace(/\\//g, '_');
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret)));
      const secretHash = btoa(String.fromCharCode(...digest)).replace(/=/g, '').replace(/\\+/g, '-').replace(/\\//g, '_');
      const id = crypto.randomUUID();
      const record = { id, name, user_id: user.id, api_key: apiKey, secret_hash: secretHash, created_at: new Date().toISOString(), revoked: false };
      await writeMeta(env, metaKey(user.id, 'credential:' + id), record);
      await writeMeta(env, 'sendvanta:storage:credential:' + apiKey, record);
      return json({ key: { id, name, api_key: apiKey, storage_secret: secret, created_at: record.created_at }, warning: 'Save the Storage Secret now. It cannot be displayed again.' }, 201);
    }
    if (parts.length === 2 && parts[0] === 'keys' && request.method === 'DELETE') {
      const id = parts[1];
      const record = await readMeta(env, metaKey(user.id, 'credential:' + id));
      if (!record || record.revoked) return json({ error: 'Active storage key not found.' }, 404);
      record.revoked = true;
      await writeMeta(env, metaKey(user.id, 'credential:' + id), record);
      await writeMeta(env, 'sendvanta:storage:credential:' + record.api_key, record);
      return json({ ok: true });
    }
    if (parts.length === 0 && request.method === "GET") {
      const all = await sdb(env, "/v1/kv?prefix=" + enc("sendvanta:storage:" + user.id + ":bucket:"));
      const start = "sendvanta:storage:" + user.id + ":bucket:";
      const buckets = (all || []).filter(x => x.key.startsWith(start) && x.key.endsWith(":info")).map(x => { try { return JSON.parse(x.value); } catch { return null; } }).filter(Boolean);
      return json({ buckets });
    }
    if (parts.length === 0 && request.method === "POST") {
      const body = await request.json(); const name = String(body.name || "").trim();
      if (!validName(name)) return json({ error: "Bucket name must be 1–63 letters, numbers, dots, underscores or hyphens." }, 400);
      const key = metaKey(user.id, "bucket:" + name + ":info");
      if (await readMeta(env, key)) return json({ error: "Bucket already exists." }, 409);
      const bucket = { name, created_at: new Date().toISOString() }; await writeMeta(env, key, bucket); return json({ bucket }, 201);
    }
    if (parts.length === 1 && request.method === "DELETE") {
      const name = parts[0]; const key = metaKey(user.id, "bucket:" + name + ":info");
      if (!await readMeta(env, key)) return json({ error: "Bucket not found." }, 404);
      const all = await sdb(env, "/v1/kv?prefix=" + enc(metaKey(user.id, "object:" + name + ":"))); const objectPrefix = metaKey(user.id, "object:" + name + ":");
      if ((all || []).some(x => x.key.startsWith(objectPrefix))) return json({ error: "Bucket must be empty before deletion." }, 409);
      await sdb(env, "/v1/kv/" + enc(key), { method: "DELETE" }); return json({ ok: true });
    }
    if (parts.length >= 2) {
      const bucket = parts[0], objectKey = parts.slice(1).join("/");
      if (!await readMeta(env, metaKey(user.id, "bucket:" + bucket + ":info"))) return json({ error: "Bucket not found." }, 404);
      const key = metaKey(user.id, "object:" + bucket + ":" + objectKey);
      if (request.method === "GET") {
        const meta = await readMeta(env, key); if (!meta) return json({ error: "Object not found." }, 404);
        const file = await telegram(env, "getFile", new URLSearchParams({ file_id: meta.file_id }));
        const payload = await fetch("https://api.telegram.org/file/bot" + env.TELEGRAM_BOT_TOKEN + "/" + file.file_path);
        if (!payload.ok) return json({ error: "Telegram could not retrieve the object." }, 502);
        return new Response(payload.body, { headers: { "Content-Type": meta.content_type || "application/octet-stream", "Content-Length": String(meta.size), "Content-Disposition": "attachment; filename*=UTF-8''" + enc(objectKey.split("/").pop()), "Cache-Control": "private, no-store" } });
      }
      if (request.method === "DELETE") {
        const meta = await readMeta(env, key); if (!meta) return json({ error: "Object not found." }, 404);
        await sdb(env, "/v1/kv/" + enc(key), { method: "DELETE" }); return json({ ok: true });
      }
      if (request.method === "PUT") {
        const size = Number(request.headers.get("Content-Length") || 0);
        if (size > 20 * 1024 * 1024) return json({ error: "Telegram Bot API download limit is 20 MB. This object is too large." }, 413);
        if (!env.TELEGRAM_STORAGE_CHAT_ID) return json({ error: "Set TELEGRAM_STORAGE_CHAT_ID to your private storage channel ID." }, 503);
        const bytes = await request.arrayBuffer();
        if (bytes.byteLength > 20 * 1024 * 1024) return json({ error: "Maximum object size is 20 MB." }, 413);
        const form = new FormData(); form.set("chat_id", env.TELEGRAM_STORAGE_CHAT_ID);
        form.set("document", new Blob([bytes], { type: request.headers.get("Content-Type") || "application/octet-stream" }), objectKey.split("/").pop() || "object");
        const sent = await telegram(env, "sendDocument", form);
        const doc = sent.document; const meta = { bucket, key: objectKey, size: doc.file_size || bytes.byteLength, content_type: request.headers.get("Content-Type") || "application/octet-stream", file_id: doc.file_id, message_id: sent.message_id, created_at: new Date().toISOString() };
        await writeMeta(env, key, meta); return json({ object: meta }, 201);
      }
    }
    if (parts.length === 1 && request.method === "GET") {
      const bucket = parts[0]; const all = await sdb(env, "/v1/kv?prefix=" + enc(metaKey(user.id, "object:" + bucket + ":"))); const objectPrefix = metaKey(user.id, "object:" + bucket + ":");
      const objects = (all || []).filter(x => x.key.startsWith(objectPrefix)).map(x => { try { return JSON.parse(x.value); } catch { return null; } }).filter(Boolean);
      return json({ objects });
    }
    return json({ error: "Storage endpoint not found." }, 404);
  } catch (error) { return json({ error: error.message || "Storage operation failed." }, 502); }
}
async function handleDatabase(request, env, user, url) {
  if (!user) return json({ error: "Sign in to manage Sandeep Database." }, 401);
  const root = "catalog:user:" + user.id + ":database:";
  try {
    if (url.pathname === "/api/platform/database/databases" && request.method === "GET") {
      const all = await sdb(env, "/v1/kv?prefix=" + enc(root));
      const databases = (all || []).filter(row => row.key.startsWith(root)).map(row => {
        try { return JSON.parse(row.value); } catch { return null; }
      }).filter(Boolean).map(db => ({ name: db.name, id: db.id, created_at: db.created_at, url: new URL("/v1/database/" + encodeURIComponent(db.name), url.origin).toString() }));
      return json({ databases });
    }
    if (url.pathname === "/api/platform/database/databases" && request.method === "POST") {
      const body = await request.json();
      const name = String(body.name || "").trim().toLowerCase();
      if (!/^[a-z0-9][a-z0-9_-]{1,47}$/.test(name)) return json({ error: "Database name must be 2–48 lowercase letters, numbers, underscores or hyphens." }, 400);
      const userKey = root + name;
      if (await sdb(env, "/v1/kv/" + enc(userKey))) return json({ error: "You already have a database with this name." }, 409);
      const globalKey = "catalog:database-name:" + name;
      if (await sdb(env, "/v1/kv/" + enc(globalKey))) return json({ error: "That database name is already in use. Choose another name." }, 409);
      const db = { id: crypto.randomUUID(), name, owner_id: user.id, created_at: new Date().toISOString() };
      const value = JSON.stringify(db);
      await sdb(env, "/v1/kv/" + enc(globalKey), { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ value }) });
      await sdb(env, "/v1/kv/" + enc(userKey), { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ value }) });
      return json({ database: { name, id: db.id, created_at: db.created_at, url: new URL("/v1/database/" + encodeURIComponent(name), url.origin).toString() } }, 201);
    }
    const parts = url.pathname.slice("/api/platform/database/databases/".length).split("/").filter(Boolean).map(decodeURIComponent);
    if (url.pathname.startsWith("/api/platform/database/databases/") && parts.length === 2 && parts[1] === "keys" && request.method === "POST") {
      const name = parts[0];
      const row = await sdb(env, "/v1/kv/" + enc(root + name));
      if (!row) return json({ error: "Database not found in your account." }, 404);
      const db = JSON.parse(row.value);
      const raw = "sdb_live_" + btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
      const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw));
      const hashText = btoa(String.fromCharCode(...new Uint8Array(hash))).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
      const record = { database_id: db.id, owner_id: user.id, created_at: new Date().toISOString(), revoked: false };
      await sdb(env, "/v1/kv/" + enc("catalog:api-key:" + hashText), { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ value: JSON.stringify(record) }) });
      return json({ api_key: raw, database: name, url: new URL("/v1/database/" + encodeURIComponent(name), url.origin).toString(), warning: "Copy this key now. It cannot be shown again." }, 201);
    }
    return json({ error: "Database management endpoint not found." }, 404);
  } catch (error) { return json({ error: error.message || "Database management failed." }, 502); }
}
export async function platformServices(request, env, user, url) {
  if (url.pathname.startsWith("/api/platform/storage")) return handleStorage(request, env, user, url);
  if (url.pathname.startsWith("/api/platform/database")) return handleDatabase(request, env, user, url);
  return null;
}
