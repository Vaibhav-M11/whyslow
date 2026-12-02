# DNS timing: spikes from public resolvers

On the development network, lookups through 1.1.1.1 and 8.8.8.8 are usually
fast (median around 10–15 ms) but sometimes take hundreds of milliseconds.
This is real network behavior, not a measurement error. Measured 2026-12-01.

## Method

Eight hostnames, three resolvers (1.1.1.1, 8.8.8.8, and the local router), three
back-to-back lookups each, over eight rounds. Our sampler and Windows'
`Resolve-DnsName -Server <ip> -DnsOnly -NoHostsFile` took turns going first.
Every packet exchange inside our samples was logged. All lookups succeeded.

Share of single-record queries (A or AAAA) slower than 100 ms, with the slowest:

| Resolver | Our sampler    | `Resolve-DnsName` |
|----------|----------------|-------------------|
| 1.1.1.1  | 19%, 1013 ms   | 12%, 618 ms       |
| 8.8.8.8  | 10%, 839 ms    | 6%, 566 ms        |
| Router   | 0.3%, 106 ms   | 0%, 99 ms         |

Our higher share is partly because our sampler ran first while caches were cold
in round 1. Over rounds 2–8, across both public resolvers, it was 11.5% against
8.3%. The rest of the gap is unexplained.

The sampler itself adds no delay: all 576 samples made exactly two exchanges
(A and AAAA), with no retries or TCP fallback, and each sample's duration was
within 18 ms of its slower exchange.

## Likely cause: cache misses at the public resolver

This is inferred from three observations:

1. Answers carrying the highest TTL seen for that record, meaning just fetched,
   were slow far more often (46% for our sampler, 30% for `Resolve-DnsName`)
   than partly aged, cached answers (2–3%).
2. Consecutive answers for one name had TTLs that rose and fell, so several
   independent caches appear to be answering.
3. Spikes tracked the distance to each domain's own name servers. Queried
   directly, those for freebsd.org, videolan.org and postgresql.org mostly took
   140–310 ms, and these domains spiked. Those for haskell.org and mariadb.org
   took about 10 ms, and these domains never exceeded 100 ms.

## What this means for a verdict

- One hostname's timing reflects cache state and the domain's name servers more
  than the resolver's health.
- A median of three does not remove spikes. It exceeded 100 ms in 14 of 64
  cases for 1.1.1.1, 7 of 64 for 8.8.8.8, and none for the router.
- A sample waits for both A and AAAA, so either one missing makes it slow.
- Compare resolvers across several hostnames, and call a resolver slow only if
  it is slow for most of them.
