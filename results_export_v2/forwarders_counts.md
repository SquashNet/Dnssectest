# Forwarding seen at the name server (counts only)

Each resolver was asked for its own name, r<number>.ok.dnsseclab2026.com, which does not exist. The name server's log shows which addresses then came to ask for that name.

* Listed resolvers: 300; live: 275.
* Asked the name server from the address that was queried: 16.
* Asked only from other addresses (they forward, or use a pool of back end addresses): 205.
* Name never reached the name server: 79 (57 of them live). A live resolver can answer without asking if it already holds the zone's NSEC record and uses it to prove the name does not exist (aggressive NSEC, RFC 8198); this is the likely reason, not verified per resolver.
* Number of different addresses that asked for one resolver's name: 1: 211, 2: 5, 3: 5.
