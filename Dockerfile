FROM rust:1.85-slim AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --bin node-415

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates libssl3 && rm -rf /var/lib/apt/lists/*
WORKDIR /data
COPY --from=builder /app/target/release/node-415 /usr/local/bin/node-415
EXPOSE 8545
ENTRYPOINT ["node-415", "--port", "8545", "--db", "/data/chain_data.json", "--dev"]
