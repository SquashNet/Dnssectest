FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends unbound \
 && rm -rf /var/lib/apt/lists/*
