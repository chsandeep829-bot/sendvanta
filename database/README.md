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

**Persistence warning for Cloudflare:** Cloudflare Container local disks are ephemeral. Do not deploy this database with its current file path on an ordinary container disk; a restart could lose data. A Cloudflare deployment must first mount durable storage (for example, an R2-backed FUSE mount) and verify write/flush/restart recovery. The Rust engine remains the database; R2 would only hold its durable log file.

Sendvanta Auth and Email still use the existing Turso adapter. They must not be switched off until a complete table/query adapter and data-preserving migration have been implemented and verified.
