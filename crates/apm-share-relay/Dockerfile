FROM rust:1.89-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p apm-share-relay

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/apm-share-relay /usr/local/bin/apm-share-relay
ENV RELAY_BIND_ADDR=0.0.0.0:8443
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/apm-share-relay"]
