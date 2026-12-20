# Sandeep Database (embedded in Sendvanta)

This directory contains the Rust Sandeep Database engine, copied into the Sendvanta monorepo from the standalone Sandeep-Database project.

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

The API exposes `/health` and authenticated `/v1/kv` routes. The data file must live on persistent storage.

## Container

Build from the repository root:

```sh
docker build -f database/Dockerfile -t sendvanta-sandeep-db ./database
docker run -d --name sendvanta-sandeep-db -p 8787:8787 \
  -v sendvanta-db-data:/var/lib/sandeep-db \
  -e SDB_API_TOKEN="$SDB_API_TOKEN" sendvanta-sandeep-db
```

The current HTTP API exposes key/value operations. Table and SDBQL operations exist in the Rust library/CLI but are not yet exposed as HTTP endpoints. Auth and Email still use the existing Turso adapter until a data-preserving migration is implemented and verified.
