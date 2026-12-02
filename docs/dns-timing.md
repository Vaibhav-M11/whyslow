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

## Benchmark hostnames

`dns.BenchmarkHosts` is the fixed set used to compare resolvers. The rules for
choosing it, from the findings above:

- The domain's own name servers must be close. That rules out the confound seen
  with freebsd.org, where the delay belongs to the target, not the user's
  network. In practice this means large anycast-backed DNS services.
- No provider or resolver gets an advantage. A resolver may answer faster for
  names hosted by its own operator, so the providers are mixed, with at most
  two of eight names on one.
- Each name has both an A and an AAAA record, because a sample waits for both,
  and a record lifetime of at least 300 seconds, so that misses are rare.

Measured 2026-12-02 from the development network. Authoritative time is the
median of five direct queries to the domain's first name server. Slow is the
share of 36 samples through 1.1.1.1 and 8.8.8.8 that took over 100 ms.

| Hostname      | DNS provider  | Authoritative | Slow |
|---------------|---------------|---------------|------|
| mariadb.org   | Cloudflare    | 13 ms         | 0%   |
| python.org    | AWS Route 53  | 11 ms         | 0%   |
| reddit.com    | AWS Route 53  | 12 ms         | 0%   |
| microsoft.com | Azure DNS     | 15 ms         | 0%   |
| bing.com      | Azure DNS     | 13 ms         | 0%   |
| go.dev        | Google Cloud  | 13 ms         | 0%   |
| apple.com     | Apple         | 10 ms         | 0%   |
| mozilla.org   | Akamai        | 11 ms         | 3%   |

Rejected after the same measurements:

| Hostname                                               | Reason                                             |
|--------------------------------------------------------|----------------------------------------------------|
| freebsd.org, wikipedia.org, ubuntu.com, debian.org     | Name servers 130–350 ms away                       |
| kernel.org, youtube.com                                | Name servers 70 ms away                            |
| haskell.org, amazon.com, github.com, twitch.tv         | No AAAA record                                     |
| rust-lang.org, docker.com, fastly.com                  | 3–8% of lookups over 100 ms, without a clear cause |
| nodejs.org, npmjs.com                                  | IPv6 record lifetime of only 60 seconds            |
| aws.amazon.com                                         | Its name server did not answer                     |

These numbers come from one network. The names were chosen for structural
reasons, namely anycast providers and a mix of operators, and the measurements
confirm that reasoning without proving it everywhere. If the set changes,
repeat the measurements.
