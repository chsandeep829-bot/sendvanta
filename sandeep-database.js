import { DurableObject } from "cloudflare:workers";

const json = (value, status = 200) => Response.json(value, {
  status,
  headers: { "Cache-Control": "no-store" }
});
const error = (message, status = 400) => json({ error: message }, status);
const validTable = name => /^[A-Za-z][A-Za-z0-9_]{0,39}$/.test(name);

export class SandeepDatabase extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx.blockConcurrencyWhile(async () => {
      const sql = this.ctx.storage.sql;
      sql.exec(`CREATE TABLE IF NOT EXISTS sdb_kv (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )`);
      sql.exec(`CREATE TABLE IF NOT EXISTS sdb_tables (
        name TEXT PRIMARY KEY,
        columns_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      )`);
      sql.exec(`CREATE TABLE IF NOT EXISTS sdb_rows (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        table_name TEXT NOT NULL,
        row_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )`);
      sql.exec("CREATE INDEX IF NOT EXISTS sdb_rows_table_id ON sdb_rows(table_name, id)");
    });
  }

  async fetch(request) {
    const url = new URL(request.url);
    const parts = url.pathname.split("/").filter(Boolean).map(part => {
      try { return decodeURIComponent(part); } catch { return null; }
    });
    if (parts.some(part => part === null)) return error("Malformed URL path.", 400);
    const method = request.method;
    const sql = this.ctx.storage.sql;

    if (url.pathname === "/health" && method === "GET") {
      return json({ status: "ok", service: "Sandeep Database", engine: "SDB SQLite Durable Object", api_version: "v1" });
    }

    if (parts[0] === "v1" && parts[1] === "kv") {
      if (parts.length === 2 && method === "GET") {
        const prefix = url.searchParams.get("prefix");
        const rows = prefix === null
          ? sql.exec("SELECT key, value FROM sdb_kv ORDER BY key").toArray()
          : sql.exec("SELECT key, value FROM sdb_kv WHERE substr(key, 1, length(?)) = ? ORDER BY key", prefix, prefix).toArray();
        return json(rows);
      }
      if (parts.length === 3) {
        const key = parts[2];
        if (!key || key.length > 240) return error("Key must contain 1–240 characters.", 400);
        if (method === "GET") {
          const row = sql.exec("SELECT key, value FROM sdb_kv WHERE key = ?", key).toArray()[0];
          return row ? json(row) : error("Key not found", 404);
        }
        if (method === "PUT") {
          let body;
          try { body = await request.json(); } catch { return error("Invalid JSON body.", 400); }
          if (typeof body.value !== "string") return error("value must be a string.", 400);
          sql.exec("INSERT INTO sdb_kv(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at", key, body.value, new Date().toISOString());
          return new Response(null, { status: 204 });
        }
        if (method === "DELETE") {
          const deleted = sql.exec("DELETE FROM sdb_kv WHERE key = ? RETURNING key", key).toArray();
          return deleted.length ? new Response(null, { status: 204 }) : error("Key not found", 404);
        }
      }
    }

    if (parts[0] === "v1" && parts[1] === "tables") {
      if (parts.length === 2 && method === "GET") {
        const tables = sql.exec("SELECT name, columns_json FROM sdb_tables ORDER BY name").toArray();
        return json(tables.map(table => ({
          name: table.name,
          columns: JSON.parse(table.columns_json),
          row_count: sql.exec("SELECT COUNT(*) AS count FROM sdb_rows WHERE table_name = ?", table.name).toArray()[0].count
        })));
      }
      if (parts.length === 3) {
        const name = parts[2];
        if (!validTable(name)) return error("Invalid table name.", 400);
        if (method === "POST") {
          let body;
          try { body = await request.json(); } catch { return error("Invalid JSON body.", 400); }
          if (!Array.isArray(body.columns) || body.columns.length < 1 || body.columns.length > 100 ||
              body.columns.some(column => typeof column !== "string" || !/^[A-Za-z][A-Za-z0-9_]{0,39}$/.test(column)) ||
              new Set(body.columns).size !== body.columns.length) {
            return error("Provide 1–100 unique valid column names.", 400);
          }
          try {
            sql.exec("INSERT INTO sdb_tables(name,columns_json,created_at) VALUES(?,?,?)", name, JSON.stringify(body.columns), new Date().toISOString());
            return json({ ok: true, name, columns: body.columns }, 201);
          } catch {
            return error("Table already exists.", 409);
          }
        }
        if (method === "GET") {
          const table = sql.exec("SELECT name, columns_json FROM sdb_tables WHERE name = ?", name).toArray()[0];
          if (!table) return error("Unknown table: " + name, 404);
          const rows = sql.exec("SELECT id, row_json FROM sdb_rows WHERE table_name = ? ORDER BY id", name).toArray()
            .map(row => ({ ...JSON.parse(row.row_json), _id: row.id }));
          return json({ name, columns: JSON.parse(table.columns_json), rows });
        }
      }
      if (parts.length === 4 && parts[3] === "rows" && method === "POST") {
        const name = parts[2];
        if (!validTable(name)) return error("Invalid table name.", 400);
        const table = sql.exec("SELECT columns_json FROM sdb_tables WHERE name = ?", name).toArray()[0];
        if (!table) return error("Unknown table: " + name, 404);
        let body;
        try { body = await request.json(); } catch { return error("Invalid JSON body.", 400); }
        const row = body?.row;
        if (!row || typeof row !== "object" || Array.isArray(row)) return error("row must be a JSON object.", 400);
        const columns = JSON.parse(table.columns_json);
        if (Object.keys(row).some(key => !columns.includes(key))) return error("Row contains an unknown column.", 400);
        const now = new Date().toISOString();
        const inserted = sql.exec("INSERT INTO sdb_rows(table_name,row_json,created_at,updated_at) VALUES(?,?,?,?) RETURNING id", name, JSON.stringify(row), now, now).toArray()[0];
        return json({ id: inserted.id }, 201);
      }
      if (parts.length === 5 && parts[3] === "rows") {
        const name = parts[2];
        const id = Number(parts[4]);
        if (!validTable(name) || !Number.isSafeInteger(id) || id < 1) return error("Invalid table or row id.", 400);
        if (method === "PUT") {
          let body;
          try { body = await request.json(); } catch { return error("Invalid JSON body.", 400); }
          const row = body?.row;
          if (!row || typeof row !== "object" || Array.isArray(row)) return error("row must be a JSON object.", 400);
          const table = sql.exec("SELECT columns_json FROM sdb_tables WHERE name = ?", name).toArray()[0];
          if (!table) return error("Unknown table: " + name, 404);
          const columns = JSON.parse(table.columns_json);
          if (Object.keys(row).some(key => !columns.includes(key))) return error("Row contains an unknown column.", 400);
          const updated = sql.exec("UPDATE sdb_rows SET row_json = ?, updated_at = ? WHERE table_name = ? AND id = ? RETURNING id", JSON.stringify(row), new Date().toISOString(), name, id).toArray();
          return updated.length ? new Response(null, { status: 204 }) : error("Row not found", 404);
        }
        if (method === "DELETE") {
          const deleted = sql.exec("DELETE FROM sdb_rows WHERE table_name = ? AND id = ? RETURNING id", name, id).toArray();
          return deleted.length ? new Response(null, { status: 204 }) : error("Row not found", 404);
        }
      }
    }
    return error("Database API endpoint not found.", 404);
  }
}
