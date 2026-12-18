FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-dnspython python3-cryptography python3-pytest dnsutils \
 && rm -rf /var/lib/apt/lists/*
