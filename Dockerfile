# syntax=docker/dockerfile:1.7

FROM rust:1-slim-bookworm AS builder
WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --bin siftlog && strip target/release/siftlog

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin siftlog \
    && mkdir -p /var/lib/siftlog/archive \
    && chown -R siftlog:siftlog /var/lib/siftlog

COPY --from=builder /build/target/release/siftlog /usr/local/bin/siftlog

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/siftlog"]
