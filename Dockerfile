# syntax=docker/dockerfile:1

# ==============================================================================
# Stage 1: Release Builder (Rust >= 1.85 for Cargo edition = "2024")
# ==============================================================================
FROM rust:1-slim-bookworm AS builder

WORKDIR /usr/src/apresentforall

# Minimal C toolchain needed to compile native crypto crates (ring / cc)
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

# Pre-compile external dependencies in a cached Docker layer
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src/bin \
    && printf 'pub fn _dummy() {}\n' > src/lib.rs \
    && printf 'fn main() {}\n' > src/main.rs \
    && printf 'fn main() {}\n' > src/bin/apfa_pqc_tool.rs \
    && cargo build --release --locked --bin apresentforall --bin apfa_pqc_tool \
    && rm -rf src target/release/deps/apresentforall* target/release/deps/libapresentforall* target/release/deps/apfa_pqc_tool* target/release/apresentforall* target/release/apfa_pqc_tool*

# Copy real application sources and build the stripped release binaries
COPY src ./src
RUN touch src/lib.rs src/main.rs src/bin/apfa_pqc_tool.rs \
    && cargo build --release --locked --bin apresentforall --bin apfa_pqc_tool \
    && strip target/release/apresentforall target/release/apfa_pqc_tool

# ==============================================================================
# Stage 2: Minimal Hardened Runtime
# ==============================================================================
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates gosu curl \
    && rm -rf /var/lib/apt/lists/*

# Create dedicated non-root user (UID/GID 1000).
# Keep /app owned by root:root (read-only to appuser); only /data is writable by appuser.
RUN groupadd --gid 1000 appuser \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app /data \
    && chown root:root /app \
    && chmod 0755 /app \
    && chown appuser:appuser /data \
    && chmod 0700 /data

WORKDIR /app

COPY --from=builder --chown=root:root /usr/src/apresentforall/target/release/apresentforall /app/apresentforall
COPY --from=builder --chown=root:root /usr/src/apresentforall/target/release/apfa_pqc_tool /app/apfa_pqc_tool
COPY --chown=root:root static /app/static
COPY --chown=root:root docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh /app/apresentforall /app/apfa_pqc_tool \
    && chmod -R a+rX,go-w /app/static

ENV HOST=0.0.0.0 \
    PORT=8080 \
    DATA_DIR=/data \
    STATIC_DIR=/app/static \
    RUST_LOG=apresentforall=info,tower_http=info

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT:-8080}/api/health" >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["/app/apresentforall"]
