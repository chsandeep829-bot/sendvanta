# Sandeep Database (embedded in Sendvanta)

This directory contains the Rust Sandeep Database engine in the Sendvanta monorepo.

## Build and test

Run from this directory:

```sh
cargo test --all-targets
cargo build --release
```

## Run the API locally

```sh
export SDB_API_TOKEN="$(openssl rand -hex 32)"
cargo run --release -- --db ./data/sendvanta.sdb serve --bind 0.0.0.0:8787
```

The API health endpoint is `GET /health`. All data endpoints require `Authorization: Bearer $SDB_API_TOKEN`.

In Sendvanta production, the Worker runs the Sandeep Database API directly inside a SQLite-backed Cloudflare Durable Object (`SandeepDatabase`). The `SANDEEP_DB` binding routes each database ID to a separate durable instance. The production API does not need Docker, a container image, `SDB_API_URL`, or a manually supplied database API token. Cloudflare Durable Object storage is metered and subject to Cloudflare plan limits.

### Key/value API

- `GET /v1/kv`
- `GET /v1/kv/:key`
- `PUT /v1/kv/:key` with `{"value":"..."}`
- `DELETE /v1/kv/:key`

### Table API

- `GET /v1/tables` — list tables and columns
- `POST /v1/tables/:name` with `{"columns":["name","email"]}` — create table
- `GET /v1/tables/:name` — read table rows
- `POST /v1/tables/:name/rows` with `{"row":{"name":"...","email":"..."}}` — insert row
- `PUT /v1/tables/:name/rows/:id` with `{"row":{"column":"new value"}}` — patch row fields
- `DELETE /v1/tables/:name/rows/:id` — delete row

### SDBQL

- `POST /v1/query` with `{"statement":"SELECT * FROM users"}`

The supported SDBQL subset is documented in the Rust library: SELECT *, INSERT ... JSON, UPDATE ... SET JSON ... WHERE id, and DELETE ... WHERE id.

## Container

Build from the repository root:

```sh
docker build -f database/Dockerfile -t sendvanta-sandeep-db ./database
docker run -d --name sendvanta-sandeep-db -p 8787:8787 \
  -v sendvanta-db-data:/var/lib/sandeep-db \
  -e SDB_API_TOKEN="$SDB_API_TOKEN" sendvanta-sandeep-db
```

**Production runtime:** Database records are stored in Durable Object SQLite storage rather than a container's local filesystem. This removes the ephemeral-container-disk issue. Confirm the Cloudflare account's current Durable Objects pricing and limits before production-scale use.

Sendvanta Auth and Email still use the existing Turso adapter. They must not be switched off until a complete table/query adapter and data-preserving migration have been implemented and verified.


## Public Sendvanta Database API

Use the Sendvanta API key created in your account with the `Authorization: Bearer sv_live_...` header. All data is automatically isolated by the API-key owner's user ID.

Base URL: `https://sendvanta.s-d.us.ci/v1/database`

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Check database service health |
| GET | `/kv` | List the caller's key/value records |
| GET | `/kv/:key` | Read a record |
| PUT | `/kv/:key` | Write `{"value":"..."}` |
| DELETE | `/kv/:key` | Delete a record |
| GET | `/tables` | List the caller's tables |
| POST | `/tables/:name` | Create a table with `{"columns":["name","email"]}` |
| GET | `/tables/:name` | Read a table and its rows |
| POST | `/tables/:name/rows` | Insert `{"row":{"name":"...","email":"..."}}` |
| PUT | `/tables/:name/rows/:id` | Patch row fields using `{"row":{"name":"..."}}` |
| DELETE | `/tables/:name/rows/:id` | Delete a row |

Example:

```bash
curl -X PUT "https://sendvanta.s-d.us.ci/v1/database/kv/theme" \
  -H "Authorization: Bearer sv_live_YOUR_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"value":"dark"}'
```

This is the public, user-authenticated API. The Rust API itself remains private behind the Worker's internal Durable Object binding.
