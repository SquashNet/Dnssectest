# Lab matrix (pass 1)

Cell: outcome, EDE codes, then (allowed) or FAIL against the RFC required outcome; no mark means PASS. Problems in brackets. V1 DO set CD clear; V2 DO and CD set; V3 EDNS without DO.

## V1

| case | zone | bind | unbound | unbound-hard | knot | pdns | dnsmasq |
|---|---|---|---|---|---|---|---|
| L1 | ok.dnsseclab2026.com. | SECURE | SECURE | SECURE | SECURE | SECURE | SECURE |
| L2 | okrsa.dnsseclab2026.com. | SECURE | SECURE | SECURE | SECURE | SECURE | SECURE |
| L3 | plain.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE |
| L4 | badsig.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede6 | SERVFAIL ede6 | SERVFAIL ede6 | SERVFAIL ede9 |
| L5 | nosig.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede10 | SERVFAIL ede10 | SERVFAIL ede10 | SERVFAIL ede10 |
| L6 | expired.dnsseclab2026.com. | SERVFAIL ede7 | SERVFAIL | SERVFAIL ede7 | SERVFAIL ede7 | SERVFAIL ede7 | SERVFAIL ede7 |
| L7 | future.dnsseclab2026.com. | SERVFAIL ede8 | SERVFAIL | SERVFAIL ede8 | SERVFAIL ede8 | SERVFAIL ede8 | SERVFAIL ede8 |
| L8 | dsbad.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede6 | SERVFAIL ede6 | SERVFAIL ede9 | SERVFAIL ede2 |
| L9 | nokey.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede9 | SERVFAIL ede6 | SERVFAIL ede9 | SERVFAIL ede9 |
| L10 | stripped.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede9 | SERVFAIL ede12 | SERVFAIL ede10 | SERVFAIL ede12 |
| L11 | c.strip.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede12 | SERVFAIL ede12 | SERVFAIL ede12 | SERVFAIL ede12 |
| L12 | rsasha1.dnsseclab2026.com. | SECURE (allowed) | SECURE (allowed) | SECURE (allowed) | SECURE (allowed) | SECURE (allowed) | SECURE (allowed) |
| L13 | alg100.dnsseclab2026.com. | INSECURE ede1 | INSECURE | INSECURE | INSECURE ede0 | INSECURE | INSECURE |
| L14 | digest100.dnsseclab2026.com. | INSECURE ede2 | INSECURE | INSECURE | INSECURE ede0 | INSECURE | INSECURE |
| L15 | dgkeys.dnsseclab2026.com. | SECURE (allowed) | SECURE (allowed) | SERVFAIL ede6 (allowed) | SECURE (allowed) | SECURE (allowed) | SECURE (allowed) |
| L16 | dgsigs.dnsseclab2026.com. | SECURE (allowed) | SECURE (allowed) | SERVFAIL ede6 (allowed) | SECURE (allowed) | SECURE (allowed) | SECURE (allowed) |
| L17 | dginsecure.dnsseclab2026.com. | SECURE (allowed) | SECURE (allowed) | SERVFAIL ede6 (allowed) | SECURE (allowed) | SECURE (allowed) | SECURE (allowed) |
| L18 | nsec.dnsseclab2026.com. | SECURE | SECURE | SECURE | SECURE | SECURE ede29 | SECURE |
| L19 | strip.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede12 | SERVFAIL ede12 | SERVFAIL ede12 | SERVFAIL ede12 |
| L20 | n3i0.dnsseclab2026.com. | SECURE | SECURE | SECURE | SECURE | SECURE | SECURE |
| L21 | n3i50.dnsseclab2026.com. | SECURE (allowed) | SECURE (allowed) | SECURE (allowed) | SECURE (allowed) | SECURE (allowed) | SECURE (allowed) |
| L22 | n3i51.dnsseclab2026.com. | INSECURE (allowed) | SECURE (allowed) | SECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | SECURE (allowed) |
| L23 | n3i150.dnsseclab2026.com. | INSECURE (allowed) | SECURE (allowed) | SECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | SECURE (allowed) |
| L24 | n3i151.dnsseclab2026.com. | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | SERVFAIL ede27 (allowed) |
| L25 | n3i500.dnsseclab2026.com. | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | SERVFAIL ede27 (allowed) |

## V2

| case | zone | bind | unbound | unbound-hard | knot | pdns | dnsmasq |
|---|---|---|---|---|---|---|---|
| L1 | ok.dnsseclab2026.com. | INSECURE | SECURE | SECURE | INSECURE | SECURE | INSECURE |
| L2 | okrsa.dnsseclab2026.com. | INSECURE | SECURE | SECURE | INSECURE | SECURE | INSECURE |
| L3 | plain.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE |
| L4 | badsig.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE ede6 | INSECURE | INSECURE ede6 | INSECURE |
| L5 | nosig.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE ede10 | INSECURE | INSECURE ede10 | INSECURE |
| L6 | expired.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE ede7 | INSECURE | INSECURE ede7 | INSECURE |
| L7 | future.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE ede8 | INSECURE | INSECURE ede8 | INSECURE |
| L8 | dsbad.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE ede6 | INSECURE | INSECURE ede9 | INSECURE |
| L9 | nokey.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE ede9 | INSECURE | INSECURE ede9 | INSECURE |
| L10 | stripped.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE ede9 | INSECURE | INSECURE ede10 | INSECURE |
| L11 | c.strip.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE ede12 | INSECURE | INSECURE ede12 | INSECURE |
| L12 | rsasha1.dnsseclab2026.com. | INSECURE | SECURE | SECURE | INSECURE | SECURE | INSECURE |
| L13 | alg100.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE |
| L14 | digest100.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE |
| L15 | dgkeys.dnsseclab2026.com. | INSECURE | SECURE | INSECURE ede6 | INSECURE | SECURE | INSECURE |
| L16 | dgsigs.dnsseclab2026.com. | INSECURE | SECURE | INSECURE ede6 | INSECURE | SECURE | INSECURE |
| L17 | dginsecure.dnsseclab2026.com. | INSECURE | SECURE | INSECURE ede6 | INSECURE | SECURE | INSECURE |
| L18 | nsec.dnsseclab2026.com. | INSECURE | SECURE | SECURE | INSECURE | SECURE ede29 | INSECURE |
| L19 | strip.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE ede12 | INSECURE | INSECURE ede12 | INSECURE |
| L20 | n3i0.dnsseclab2026.com. | INSECURE | SECURE | SECURE | INSECURE | SECURE | INSECURE |
| L21 | n3i50.dnsseclab2026.com. | INSECURE | SECURE | SECURE | INSECURE | SECURE | INSECURE |
| L22 | n3i51.dnsseclab2026.com. | INSECURE | SECURE | SECURE | INSECURE | INSECURE | INSECURE |
| L23 | n3i150.dnsseclab2026.com. | INSECURE | SECURE | SECURE | INSECURE | INSECURE | INSECURE |
| L24 | n3i151.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE |
| L25 | n3i500.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE |

## V3

| case | zone | bind | unbound | unbound-hard | knot | pdns | dnsmasq |
|---|---|---|---|---|---|---|---|
| L1 | ok.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE |
| L2 | okrsa.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE |
| L3 | plain.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE |
| L4 | badsig.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede6 | SERVFAIL ede6 | INSECURE FAIL | SERVFAIL ede9 |
| L5 | nosig.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede10 | SERVFAIL ede10 | INSECURE FAIL | SERVFAIL ede10 |
| L6 | expired.dnsseclab2026.com. | SERVFAIL ede7 | SERVFAIL | SERVFAIL ede7 | SERVFAIL ede7 | INSECURE FAIL | SERVFAIL ede7 |
| L7 | future.dnsseclab2026.com. | SERVFAIL ede8 | SERVFAIL | SERVFAIL ede8 | SERVFAIL ede8 | INSECURE FAIL | SERVFAIL ede8 |
| L8 | dsbad.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede6 | SERVFAIL ede6 | INSECURE FAIL | SERVFAIL ede2 |
| L9 | nokey.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede9 | SERVFAIL ede6 | INSECURE FAIL | SERVFAIL ede9 |
| L10 | stripped.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede9 | SERVFAIL ede12 | INSECURE FAIL | SERVFAIL ede12 |
| L11 | c.strip.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede12 | SERVFAIL ede12 | INSECURE FAIL | SERVFAIL ede12 |
| L12 | rsasha1.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE |
| L13 | alg100.dnsseclab2026.com. | INSECURE ede1 | INSECURE | INSECURE | INSECURE ede0 | INSECURE | INSECURE |
| L14 | digest100.dnsseclab2026.com. | INSECURE ede2 | INSECURE | INSECURE | INSECURE ede0 | INSECURE | INSECURE |
| L15 | dgkeys.dnsseclab2026.com. | INSECURE (allowed) | INSECURE (allowed) | SERVFAIL ede6 (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) |
| L16 | dgsigs.dnsseclab2026.com. | INSECURE (allowed) | INSECURE (allowed) | SERVFAIL ede6 (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) |
| L17 | dginsecure.dnsseclab2026.com. | INSECURE (allowed) | INSECURE (allowed) | SERVFAIL ede6 (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) |
| L18 | nsec.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE |
| L19 | strip.dnsseclab2026.com. | SERVFAIL | SERVFAIL | SERVFAIL ede12 | SERVFAIL ede12 | INSECURE FAIL | SERVFAIL ede12 |
| L20 | n3i0.dnsseclab2026.com. | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE | INSECURE |
| L21 | n3i50.dnsseclab2026.com. | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) |
| L22 | n3i51.dnsseclab2026.com. | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) |
| L23 | n3i150.dnsseclab2026.com. | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) |
| L24 | n3i151.dnsseclab2026.com. | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | SERVFAIL ede27 (allowed) |
| L25 | n3i500.dnsseclab2026.com. | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | INSECURE (allowed) | SERVFAIL ede27 (allowed) |
