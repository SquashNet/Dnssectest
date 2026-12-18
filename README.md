# dnssectest: a DNSSEC testing tool for resolvers

CSE 4402 Network Security, Fall 2026 (Prof. Amir Herzberg).

This tool checks whether a DNS resolver validates DNSSEC correctly, including the downgrade defenses.

How it works:

* It asks a resolver one question per test.
* Each question is about a name whose zone is correct, or broken in exactly one way.
* It compares the answer with what the RFCs require.
* Every answer becomes one of five results: SECURE, INSECURE, SERVFAIL, OTHER or NO REPLY.

It was used on two groups:

* **Part A, lab:** BIND, Unbound (default and hardened), Knot Resolver, PowerDNS Recursor and dnsmasq, in Docker. 25 tests, asked 3 ways, with a fresh resolver for every question.
* **Part B, open resolvers:** six public services and 294 open resolvers from a public list, asked the same 25 tests.

All test zones are under my own signed domain, `dnsseclab2026.com`, which is linked to the real root. The report explains the method and the results.

## Files

| Path | What it is |
|---|---|
| `dnssectest/cases.py` | the 25 tests and their expected results |
| `dnssectest/zones.py`, `zonefile.py`, `zonetool.py` | builds and signs the test zones, and checks each one |
| `dnssectest/authsrv.py` | the name server for the test zones |
| `dnssectest/authcheck.py` | checks every answer of the name server against the zone files |
| `dnssectest/probe.py`, `classify.py` | sends a question like a normal client, and sorts the answer into a result |
| `dnssectest/lab.py`, `labrun.py` | Part A: resolver containers, their settings, and the lab run |
| `dnssectest/openrun.py` | Part B: name check, liveness check, and the slow, rate limited run |
| `dnssectest/report.py` | writes the result tables |
| `dnssectest/cli.py` | the command line |
| `docker/` | build files for the tools container and the resolvers (Debian 13) |
| `rootdata/` | root server list and root keys (20326 and 38696) |
| `config.json` | the domain and the name server address |
| `tests/` | automated tests (pytest) |
| `results_export_v2/` | the result tables from 17 and 18 December 2026 |

## How to run

Code that needs dnspython runs inside the tools container. The rest uses only standard Python and Docker.

```
python3 -m dnssectest.cli build        # build and sign the zones (keys are made once, in keys/)
python3 -m dnssectest.cli selfcheck    # check every zone
python3 -m dnssectest.cli authcheck IP # check the public name server
python3 -m dnssectest.cli labup        # create the lab network
python3 -m dnssectest.cli network      # check that no port is open and nothing intercepts DNS
python3 -m dnssectest.cli labrun pilot # small test run; "labrun full" runs all 900 questions
python3 -m dnssectest.cli qualify      # Part B: check each name with three well known resolvers
python3 -m dnssectest.cli openrun      # Part B: liveness check, then the run
python3 -m dnssectest.cli report       # write the tables
```

Start the name server with `python3 -m dnssectest.authsrv BUILD_DIR ADDRESS 53 --log FILE`. It only answers for the configured domain, refuses ANY questions and limits how fast it replies.

## Results

`results_export_v2/` holds the tables:

* `lab_matrix`: every Part A result
* `ede_table`: error codes
* `downgrade_scores.csv`: L15 to L17, scored against the RFCs and the slides
* `unstable_cells.csv`: results that changed between the two rounds (none)
* `compare_12dec`: comparison with the first run on 12 December
* `qualify.csv`: the name check
* `open_summary.csv`, `open_matrix.csv`: Part B
* `forwarders_counts.md`: how many resolvers pass questions on
* `findings.md`: the findings in short
* `versions.txt`: software versions

## Not included

The private signing keys, the raw results, the name server logs and the list of sampled resolver addresses are not published. Sampled resolvers appear in the tables only as numbers.
