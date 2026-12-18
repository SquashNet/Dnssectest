# Findings from the lab matrix

Each line restates cells of lab_matrix.md (pass 1).

Queries: 900 (2 passes). Cells that differ between passes: 0.

## Verdicts per column (all variants)
* bind: 58 PASS, 17 ALLOWED, 0 FAIL
* unbound: 58 PASS, 17 ALLOWED, 0 FAIL
* unbound-hard: 58 PASS, 17 ALLOWED, 0 FAIL
* knot: 58 PASS, 17 ALLOWED, 0 FAIL
* pdns: 49 PASS, 17 ALLOWED, 9 FAIL
* dnsmasq: 58 PASS, 17 ALLOWED, 0 FAIL

## FAIL cells
* bind: none
* unbound: none
* unbound-hard: none
* knot: none
* pdns: L4 V3 INSECURE FAIL; L5 V3 INSECURE FAIL; L6 V3 INSECURE FAIL; L7 V3 INSECURE FAIL; L8 V3 INSECURE FAIL; L9 V3 INSECURE FAIL; L10 V3 INSECURE FAIL; L11 V3 INSECURE FAIL; L19 V3 INSECURE FAIL
* dnsmasq: none

## Downgrade cases (V1)
RFC 6840 5.11 expects SECURE (any one valid path is enough); the slides' prevention expects SERVFAIL.
* L15 DS alg 13 and alg 8; zone has the alg 8 key only: bind SECURE, unbound SECURE, unbound-hard SERVFAIL, knot SECURE, pdns SECURE, dnsmasq SECURE
  * as the RFC expects: bind, unbound, knot, pdns, dnsmasq
  * as the slides expect: unbound-hard
* L16 KSK and ZSK for alg 8 and 13; alg 13 RRSIG over DNSKEY made by the ZSK, not the KSK: bind SECURE, unbound SECURE, unbound-hard SERVFAIL, knot SECURE, pdns SECURE, dnsmasq SECURE
  * as the RFC expects: bind, unbound, knot, pdns, dnsmasq
  * as the slides expect: unbound-hard
* L17 KSK and ZSK for alg 8 and 13; www A signed by the alg 8 ZSK only: bind SECURE, unbound SECURE, unbound-hard SERVFAIL, knot SECURE, pdns SECURE, dnsmasq SECURE
  * as the RFC expects: bind, unbound, knot, pdns, dnsmasq
  * as the slides expect: unbound-hard
* unbound default vs hardened, V1 outcomes that differ: L15 SECURE vs SERVFAIL; L16 SECURE vs SERVFAIL; L17 SECURE vs SERVFAIL

## NSEC3 iterations (V1)
* bind: 0 SECURE, 50 SECURE, 51 INSECURE, 150 INSECURE, 151 INSECURE, 500 INSECURE (highest SECURE: 50)
* unbound: 0 SECURE, 50 SECURE, 51 SECURE, 150 SECURE, 151 INSECURE, 500 INSECURE (highest SECURE: 150)
* unbound-hard: 0 SECURE, 50 SECURE, 51 SECURE, 150 SECURE, 151 INSECURE, 500 INSECURE (highest SECURE: 150)
* knot: 0 SECURE, 50 SECURE, 51 INSECURE, 150 INSECURE, 151 INSECURE, 500 INSECURE (highest SECURE: 50)
* pdns: 0 SECURE, 50 SECURE, 51 INSECURE, 150 INSECURE, 151 INSECURE, 500 INSECURE (highest SECURE: 50)
* dnsmasq: 0 SECURE, 50 SECURE, 51 SECURE, 150 SECURE, 151 SERVFAIL, 500 SERVFAIL (highest SECURE: 150)

## EDE
* bind: code 1 x1, code 2 x1, code 7 x1, code 8 x1
* unbound: no EDE in any V1 reply
* unbound-hard: code 6 x5, code 7 x1, code 8 x1, code 9 x2, code 10 x1, code 12 x2
* knot: code 0 x2, code 6 x3, code 7 x1, code 8 x1, code 10 x1, code 12 x3
* pdns: code 6 x1, code 7 x1, code 8 x1, code 9 x2, code 10 x2, code 12 x2, code 29 x1
* dnsmasq: code 2 x1, code 7 x1, code 8 x1, code 9 x2, code 10 x1, code 12 x3, code 27 x2

## Protocol bits
* bind: no wrong address, RCODE or RRSIG without DO
* unbound: no wrong address, RCODE or RRSIG without DO
* unbound-hard: no wrong address, RCODE or RRSIG without DO
* knot: no wrong address, RCODE or RRSIG without DO
* pdns: no wrong address, RCODE or RRSIG without DO
* dnsmasq: no wrong address, RCODE or RRSIG without DO

## Compared with 12 December (compare_12dec.md)
* 395 cells same, 1 changed, 54 not comparable (L15 to L17).
* L19 V2 pdns: SERVFAIL then, INSECURE now

# Findings from the open resolvers (Part B)

A result describes the service at that address. It may forward to another resolver.

Listed: 300. Live: 275. Tested: 275 (6 services, 269 sampled). Test queries answered or timed out: 9625.

## Profiles
* sampled resolvers: validating 126, partial 39, not validating 104, unsafe 0, no data 0
* Google 8.8.8.8: validating
* Cloudflare 1.1.1.1: validating
* Quad9 9.9.9.9: validating
* OpenDNS 208.67.222.222: validating
* AdGuard 94.140.14.14: validating
* Yandex 77.88.8.8: not validating
* of the 104 sampled not validating, 0 set AD on L1 and still answered L4 or L8 (without AD); 102 did not set AD on L1
* sampled partial, by outcome of L1 / L4 / L8: INSECURE / SERVFAIL / SERVFAIL: 28; INSECURE / NO_REPLY / NO_REPLY: 3; INSECURE / NO_REPLY / SERVFAIL: 3; SECURE / NO_REPLY / NO_REPLY: 1; SECURE / NO_REPLY / SERVFAIL: 1; SERVFAIL / SERVFAIL / SERVFAIL: 1; NO_REPLY / SERVFAIL / NO_REPLY: 1; INSECURE / SERVFAIL / NO_REPLY: 1
* sampled unsafe, AD seen on: none

## Broken names among the 131 validating resolvers (V1)
* L4 www.badsig.dnsseclab2026.com. (one byte of the www A RRSIG flipped): SERVFAIL 131
* L5 www.nosig.dnsseclab2026.com. (www A has no RRSIG): INSECURE 1, SERVFAIL 129, NO_REPLY 1
* L6 www.expired.dnsseclab2026.com. (www A RRSIG expired one day ago): INSECURE 1, SERVFAIL 130
* L7 www.future.dnsseclab2026.com. (www A RRSIG valid from 7 days ahead): INSECURE 1, SERVFAIL 130
* L8 www.dsbad.dnsseclab2026.com. (parent DS is the hash of another key): SERVFAIL 131
* L9 www.nokey.dnsseclab2026.com. (DS at parent, RRSIGs, no DNSKEY): INSECURE 1, SERVFAIL 130
* L10 www.stripped.dnsseclab2026.com. (DS at parent, zone has no DNSSEC records): INSECURE 1, SERVFAIL 130
* L11 www.c.strip.dnsseclab2026.com. (child signed, no DS, parent zone strip has no NSEC): INSECURE 1, SERVFAIL 130
* L19 nx.strip.dnsseclab2026.com. (NXDOMAIN with no NSEC proof): INSECURE 1, SERVFAIL 130

## Algorithms and NSEC3 iterations among the validating resolvers (V1)
* L2 www.okrsa.dnsseclab2026.com.: SECURE 130, INSECURE 1
* L12 www.rsasha1.dnsseclab2026.com.: SECURE 127, INSECURE 4
* L13 www.alg100.dnsseclab2026.com.: INSECURE 130, SERVFAIL 1
* L14 www.digest100.dnsseclab2026.com.: INSECURE 123, SERVFAIL 8
* L15 www.dgkeys.dnsseclab2026.com.: SECURE 130, INSECURE 1
* L16 www.dgsigs.dnsseclab2026.com.: SECURE 130, INSECURE 1
* L17 www.dginsecure.dnsseclab2026.com.: SECURE 131
* L20 nx.n3i0.dnsseclab2026.com.: SECURE 130, NO_REPLY 1
* L21 nx.n3i50.dnsseclab2026.com.: SECURE 130, INSECURE 1
* L22 nx.n3i51.dnsseclab2026.com.: SECURE 118, INSECURE 12, NO_REPLY 1
* L23 nx.n3i150.dnsseclab2026.com.: SECURE 112, INSECURE 18, NO_REPLY 1
* L24 nx.n3i151.dnsseclab2026.com.: SECURE 3, INSECURE 71, SERVFAIL 56, NO_REPLY 1
* L25 nx.n3i500.dnsseclab2026.com.: SECURE 2, INSECURE 72, SERVFAIL 56, NO_REPLY 1

## Downgrade cases (V1): services, then validating sampled resolvers
* L15 DS alg 13 and alg 8; zone has the alg 8 key only: Google SECURE, Cloudflare SECURE, Quad9 SECURE, OpenDNS SECURE, AdGuard SECURE, Yandex SECURE; of 126 validating sampled, 125 as the RFC expects (SECURE), 0 as the slides expect (SERVFAIL)
* L16 KSK and ZSK for alg 8 and 13; alg 13 RRSIG over DNSKEY made by the ZSK, not the KSK: Google SECURE, Cloudflare SECURE, Quad9 SECURE, OpenDNS SECURE, AdGuard SECURE, Yandex SECURE; of 126 validating sampled, 125 as the RFC expects (SECURE), 0 as the slides expect (SERVFAIL)
* L17 KSK and ZSK for alg 8 and 13; www A signed by the alg 8 ZSK only: Google SECURE, Cloudflare SECURE, Quad9 SECURE, OpenDNS SECURE, AdGuard SECURE, Yandex SECURE; of 126 validating sampled, 126 as the RFC expects (SECURE), 0 as the slides expect (SERVFAIL)

## Other
* Replies with an address that differs from the usual answer for the name (counted above as answered): 7, from 3 resolvers (L12 V1, L12 V1, L7 V1, L8 V1, L9 V1, L4 V2, L9 V2)
* Of the 126 sampled validating resolvers, 126 returned data for at least one broken name with CD set, 124 for all.
* Sampled resolvers with RRSIG without DO (L1 V3): 0 of 262 that replied
* Sampled resolvers with AD without DO (L1 V3): 0 of 262 that replied
* Sampled resolvers that returned an EDE code at least once: 127 of 269
