#!/bin/sh
# Offline end to end check: the name server and authcheck in one container
# that has no network (--network none), over loopback.
set -e
python3 -m dnssectest.authsrv build_v2 127.0.0.1 53 --log /tmp/query.log &
sleep 2
python3 -m dnssectest.authcheck 127.0.0.1 --offline
echo "query log: $(wc -l < /tmp/query.log) lines; truncated over UDP: $(grep -c truncated /tmp/query.log || true); limited: $(grep -c limited /tmp/query.log || true)"
