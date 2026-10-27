# --- Build ---
FROM rust:1.83-slim-bookworm AS builder
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
COPY templates ./templates
COPY static ./static
RUN cargo build --release

# --- Run : binaire unique, tout est embarqué ---
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/arthurp-hub /usr/local/bin/arthurp-hub
ENV BIND_ADDR=0.0.0.0:3000 RUST_LOG=info
EXPOSE 3000
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/arthurp-hub"]
