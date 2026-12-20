FROM rust:1.85-slim AS builder
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 sdb && mkdir -p /var/lib/sandeep-db && chown -R sdb:sdb /var/lib/sandeep-db
COPY --from=builder /app/target/release/sandeep-database /usr/local/bin/sdb
USER sdb
ENV SDB_API_TOKEN=""
EXPOSE 8787
VOLUME ["/var/lib/sandeep-db"]
CMD ["sandeep-database", "--db", "/var/lib/sandeep-db/main.sdb", "serve", "--bind", "0.0.0.0:8787"]
