// Package traceroute measures per-hop latency via raw ICMP probes.
//
// This requires elevated privileges (Administrator on Windows, root or
// CAP_NET_RAW/setcap on Linux and macOS). Callers should check privilege
// up front and degrade gracefully (skip this panel, DNS-only results)
// rather than fail outright — see internal/diagnostic.
package traceroute
