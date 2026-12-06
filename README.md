# whyslow

[![CI](https://github.com/Vaibhav-M11/whyslow/actions/workflows/ci.yml/badge.svg)](https://github.com/Vaibhav-M11/whyslow/actions/workflows/ci.yml)

A terminal tool that explains **why** an internet connection is slow, not only
how fast it is.

A speed test gives you a Mbps figure. `whyslow` times DNS lookups and each hop
on the route at the same time, then says which of them is the problem, if either
is. Results appear live as they arrive.

```
whyslow · 8.8.8.8   11s

✓ DNS  24/24 lookups
  hostname       your DNS      Cloudflare    Google
  mariadb.org    13ms          12ms          15ms
  python.org     14ms          12ms          12ms
  reddit.com     14ms          11ms          10ms
  microsoft.com  11ms          11ms          8.2ms
  bing.com       16ms          9.4ms         10ms
  go.dev         18ms          14ms          12ms
  apple.com      15ms          10ms          10ms
  mozilla.org    12ms          11ms          71ms

✓ Route
   1  192.168.1.1         14ms
   2  198.51.100.1         5ms
   3  198.51.100.2         5ms
   4  198.51.100.3         6ms
   5  198.51.100.4         5ms
   6  198.51.100.5         6ms
   7  198.51.100.6         4ms
   8  *
   9  *
  10  203.0.113.1         11ms
  11  203.0.113.2          9ms
  12  203.0.113.3          6ms
  13  8.8.8.8              6ms  destination

Verdict: healthy
  Every check ran and found no problem.

q quit · the full report is printed on exit
```

*Output from a real run, with the router addresses replaced.*

## Install

You need Go 1.26 or later.

```sh
go install github.com/Vaibhav-M11/whyslow@latest
```

This puts a `whyslow` program in `$(go env GOPATH)/bin`, or in `GOBIN` if you
have set it. Make sure that folder is on your `PATH`.

## Run it

From a clone of this repository:

```sh
go run .                      # trace to 8.8.8.8
go run . example.com          # trace to another host
go run . --plain              # no live view, print the report only
```

An installed copy takes the same arguments, for example `whyslow example.com`.
`whyslow --version` prints the version, the Go version and the platform.

To build a binary:

```sh
go build -o whyslow.exe .                  # Windows
CGO_ENABLED=0 go build -o whyslow .        # Linux and macOS, statically linked on Linux
```

Press `q`, `Esc` or `Ctrl-C` to leave the live view. The full report, including
every probe, stays in your terminal. If the output is piped or redirected, only
the report is printed.

The DNS table needs a window of at least 34 rows. In a shorter one it becomes a
single line of medians, so the hops stay visible.

### Privileges

| System  | Traceroute needs |
|---------|------------------|
| Windows | Nothing extra |
| Linux   | Root, or `sudo setcap cap_net_raw+ep <path to whyslow>` |
| macOS   | Root (`sudo whyslow`) |

Without them, `whyslow` skips the trace, says so, and checks DNS only. The
verdict is then at best "inconclusive" unless DNS itself is the problem.

## What it measures

**DNS.** Eight hostnames are looked up through three resolvers: the DNS servers
your system is configured with, Cloudflare (1.1.1.1) and Google (8.8.8.8). Each
pair is sampled three times and the median reported. Lookups go straight to the
server, which on Windows bypasses the system's DNS cache.

**Route.** An ICMP traceroute with three probes per hop. It stops at the
destination, after 8 silent hops in a row, after 30 hops, or after 30 seconds,
and the report says which.

## How it decides

| Verdict | Meaning |
|---|---|
| DNS-bound | Your DNS server failed or took over 100 ms for more than half the hostnames, while a public resolver did not. |
| Hop-latency-bound | A hop adds at least 50 ms and the next two answering hops still show it. |
| Routing-bound | The destination takes at least 100 ms, and at least twice as long as the slowest hop before it. |
| Healthy | Every check ran and found nothing. |
| Inconclusive | Something could not be checked, or the data does not explain itself, such as every resolver being slow. |

If more than one problem is found, all are listed, and the verdict is the first
in the order DNS, hop, routing.

Two principles shape these rules. A single slow reply proves little: routers
often answer ICMP slowly, and public resolvers have occasional slow lookups. And
missing data is never treated as a pass or a failure.

## What turned out not to be obvious

- **Windows raw sockets did not show the route.** In testing they received the
  destination's reply but none from intermediate hops, even when elevated.
  Windows therefore uses the ICMP API (`IcmpSendEcho`), which needs no
  elevation. Linux and macOS use raw sockets.
- **The system resolver looked unbeatable.** Windows was answering from its
  cache, with a median near 0.5 ms against 4–6 ms for an uncached lookup. The
  comparison now skips the cache.
- **Public resolvers spike.** Some lookups took hundreds of milliseconds, and
  Windows' own `Resolve-DnsName` showed the same, most likely because the name
  was not in the resolver's cache. This is why the verdict uses several
  hostnames with nearby name servers. See
  [docs/dns-timing.md](docs/dns-timing.md).
- **A dead DNS server could go undiagnosed.** Looking up hostnames one by one,
  the time limit ran out after 2 of 8. Looking them up in parallel measures all
  of them in about 15 seconds.

## Limitations

- The thresholds are judgment calls based on a healthy connection. **They have
  not been validated on a genuinely slow one.**
- The dead-DNS-server case has only been simulated.
- On macOS the unit tests pass in CI, but a real trace there has never been
  run, because CI has no root access.
- IPv4 only, and the trace uses ICMP. Many destinations ignore ICMP, which ends
  the trace early without meaning that anything is wrong.
- If your configured DNS server is a local cache, such as `systemd-resolved` on
  Linux, "your DNS" still shows cached timings.
- Querying your DNS server directly also skips Windows rules for particular
  names, such as those a VPN may add.
- Running lookups in parallel adds a few milliseconds to each timing.

## Development

```sh
go test ./...                 # includes tests that need internet access
go test -short ./...          # skips them
go test -race ./...           # needs a C compiler
go test ./internal/traceroute -run Live -v -live    # trace a real route
```

| Package | Role |
|---|---|
| `cmd` | Command line and plain-text report |
| `internal/dns` | Timed lookups |
| `internal/traceroute` | Per-hop probes, with a backend per platform |
| `internal/diagnostic` | Turns measurements into a verdict; does no I/O |
| `internal/runner` | Runs both measurements together and reports progress |
| `internal/tui` | Live view, built with Bubble Tea |
| `internal/present` | Formatting shared by both views |

## License

[MIT](LICENSE)
