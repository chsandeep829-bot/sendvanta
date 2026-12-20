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
export { handleDatabase };
