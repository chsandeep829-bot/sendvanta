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
  if (!env.SANDEEP_DB) throw new Error("Sandeep Database container binding is unavailable. Deploy the Sendvanta Worker with its database container.");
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
async function handleStorage(request, env, user, url) {
  if (!user) return json({ error: "Sign in to use Sandeep Storage." }, 401);
  const prefix = "/api/platform/storage";
  const parts = url.pathname.slice(prefix.length).split("/").filter(Boolean).map(decodeURIComponent);
  try {
    if (parts.length === 0 && request.method === "GET") {
      const all = await sdb(env, "/v1/kv");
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
      const all = await sdb(env, "/v1/kv"); const objectPrefix = metaKey(user.id, "object:" + name + ":");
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
      const bucket = parts[0]; const all = await sdb(env, "/v1/kv"); const objectPrefix = metaKey(user.id, "object:" + bucket + ":");
      const objects = (all || []).filter(x => x.key.startsWith(objectPrefix)).map(x => { try { return JSON.parse(x.value); } catch { return null; } }).filter(Boolean);
      return json({ objects });
    }
    return json({ error: "Storage endpoint not found." }, 404);
  } catch (error) { return json({ error: error.message || "Storage operation failed." }, 502); }
}
async function handleDatabase(request, env, user, url) {
  if (!user) return json({ error: "Sign in to use Sandeep Database." }, 401);
  try {
    if (url.pathname === "/api/platform/database/health" && request.method === "GET") {
      const result = await sdb(env, "/health");
      return json({ online: result?.status === "ok", message: result }, result?.status === "ok" ? 200 : 502);
    }
    if (url.pathname === "/api/platform/database/kv" && request.method === "GET") { const all = await sdb(env, "/v1/kv"); const prefix = "user:" + user.id + ":"; return json({ items: (all || []).filter(x => x.key.startsWith(prefix)).map(x => ({ key: x.key.slice(prefix.length), value: x.value })) }); }
    if (url.pathname === "/api/platform/database/kv" && request.method === "PUT") {
      const body = await request.json(); if (typeof body.key !== "string" || !body.key || body.key.length > 240 || typeof body.value !== "string") return json({ error: "Provide a key (max 240 characters) and string value." }, 400);
      await sdb(env, "/v1/kv/" + enc("user:" + user.id + ":" + body.key), { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ value: body.value }) });
      return json({ ok: true });
    }
    const base = "/api/platform/database";
    const parts = url.pathname.slice(base.length).split("/").filter(Boolean);
    const tablePrefix = await userTablePrefix(user.id);
    if (parts[0] === "tables" && parts.length === 1 && request.method === "GET") {
      const tables = await sdb(env, "/v1/tables") || [];
      return json({ tables: tables.filter(t => t.name.startsWith(tablePrefix)).map(t => ({ ...t, name: t.name.slice(tablePrefix.length) })) });
    }
    if (parts[0] === "tables" && parts.length === 2 && request.method === "POST") {
      const name = decodeURIComponent(parts[1]); const body = await request.json();
      if (!/^[a-zA-Z][a-zA-Z0-9_]{0,62}$/.test(name) || !Array.isArray(body.columns) || !body.columns.length || body.columns.length > 100 || body.columns.some(c => typeof c !== "string" || !/^[a-zA-Z][a-zA-Z0-9_]{0,62}$/.test(c))) return json({ error: "Provide a valid table name and 1–100 valid column names." }, 400);
      await sdb(env, "/v1/tables/" + enc(tablePrefix + name), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ columns: body.columns }) });
      return json({ ok: true }, 201);
    }
    if (parts[0] === "tables" && parts.length === 2 && request.method === "GET") return json(await sdb(env, "/v1/tables/" + enc(tablePrefix + decodeURIComponent(parts[1]))));
    if (parts[0] === "tables" && parts.length === 3 && parts[2] === "rows" && request.method === "POST") {
      const body = await request.json(); if (!body.row || typeof body.row !== "object" || Array.isArray(body.row)) return json({ error: "row must be a JSON object." }, 400);
      return json(await sdb(env, "/v1/tables/" + enc(tablePrefix + decodeURIComponent(parts[1])) + "/rows", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ row: body.row }) }), 201);
    }
    if (parts[0] === "tables" && parts.length === 4 && parts[2] === "rows" && /^\d+$/.test(parts[3]) && request.method === "PUT") {
      const body = await request.json(); if (!body.row || typeof body.row !== "object" || Array.isArray(body.row)) return json({ error: "row must be a JSON object." }, 400);
      await sdb(env, "/v1/tables/" + enc(tablePrefix + decodeURIComponent(parts[1])) + "/rows/" + parts[3], { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ row: body.row }) });
      return json({ ok: true });
    }
    if (parts[0] === "tables" && parts.length === 4 && parts[2] === "rows" && /^\d+$/.test(parts[3]) && request.method === "DELETE") {
      await sdb(env, "/v1/tables/" + enc(tablePrefix + decodeURIComponent(parts[1])) + "/rows/" + parts[3], { method: "DELETE" });
      return json({ ok: true });
    }
    if (parts[0] === "query" && parts.length === 1 && request.method === "POST") {
      const body = await request.json();
      if (typeof body.statement !== "string" || !body.statement.trim() || body.statement.length > 100000) return json({ error: "Provide an SDBQL statement (max 100,000 characters)." }, 400);
      const statement = body.statement.trim().replace(/;$/, "").trim();
      let match, scopedStatement;
      if ((match = statement.match(/^SELECT\\s+\\*\\s+FROM\\s+([A-Za-z][A-Za-z0-9_]{0,39})$/i))) scopedStatement = "SELECT * FROM " + tablePrefix + match[1];
      else if ((match = statement.match(/^INSERT\\s+INTO\\s+([A-Za-z][A-Za-z0-9_]{0,39})\\s+JSON\\s+([\\s\\S]+)$/i))) scopedStatement = "INSERT INTO " + tablePrefix + match[1] + " JSON " + match[2];
      else if ((match = statement.match(/^UPDATE\\s+([A-Za-z][A-Za-z0-9_]{0,39})\\s+SET\\s+JSON\\s+([\\s\\S]+)\\s+WHERE\\s+id\\s*=\\s*(\\d+)$/i))) scopedStatement = "UPDATE " + tablePrefix + match[1] + " SET JSON " + match[2] + " WHERE id = " + match[3];
      else if ((match = statement.match(/^DELETE\\s+FROM\\s+([A-Za-z][A-Za-z0-9_]{0,39})\\s+WHERE\\s+id\\s*=\\s*(\\d+)$/i))) scopedStatement = "DELETE FROM " + tablePrefix + match[1] + " WHERE id = " + match[2];
      else return json({ error: "Unsupported or unsafe SDBQL statement. Use SELECT, INSERT, UPDATE or DELETE against one of your own tables." }, 400);
      return json(await sdb(env, "/v1/query", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ statement: scopedStatement }) }));
    }
    return json({ error: "Database endpoint not found." }, 404);
  } catch (error) { return json({ error: error.message || "Database operation failed." }, 502); }
}
export async function platformServices(request, env, user, url) {
  if (url.pathname.startsWith("/api/platform/storage")) return handleStorage(request, env, user, url);
  if (url.pathname.startsWith("/api/platform/database")) return handleDatabase(request, env, user, url);
  return null;
}
