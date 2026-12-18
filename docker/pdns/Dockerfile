FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends pdns-recursor \
 && rm -rf /var/lib/apt/lists/*
