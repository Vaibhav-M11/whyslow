// Package dns times lookups against the system resolver and a set of
// public resolvers (1.1.1.1, 8.8.8.8) to flag DNS as a bottleneck.
package dns

import (
	"context"
	"net"
	"time"
)

// SystemResolver is a sentinel resolver address meaning "use the OS's
// configured default resolver" rather than dialing a specific server.
const SystemResolver = ""

// Well-known public resolvers, as "host:port" addresses suitable for
// Resolvers.
const (
	Cloudflare = "1.1.1.1:53"
	Google     = "8.8.8.8:53"
)

// DialTimeout bounds how long a single resolver dial may take, as a
// fallback when the caller's context has no deadline of its own.
const DialTimeout = 5 * time.Second

// Result is the outcome of resolving one host against one resolver.
type Result struct {
	Resolver string
	IPs      []net.IP
	Duration time.Duration
	Err      error
}

// Lookup resolves host against each of the given resolver addresses and
// times each lookup independently. A resolver address is either
// SystemResolver (the OS default) or a "host:port" address such as
// Cloudflare or Google. Results are returned in the same order as
// resolvers.
func Lookup(ctx context.Context, host string, resolvers []string) []Result {
	results := make([]Result, len(resolvers))
	for i, resolverAddr := range resolvers {
		results[i] = lookupOne(ctx, host, resolverAddr)
	}
	return results
}

func lookupOne(ctx context.Context, host, resolverAddr string) Result {
	resolver := &net.Resolver{}
	if resolverAddr != SystemResolver {
		resolver.PreferGo = true
		resolver.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			// DNS over TCP, even for the initial query: keeps dial
			// behavior (refused vs. timed out) deterministic across
			// platforms, since a plain UDP "dial" never fails on its
			// own — only a later read would notice no response.
			d := net.Dialer{Timeout: DialTimeout}
			return d.DialContext(ctx, "tcp", resolverAddr)
		}
	}

	start := time.Now()
	ips, err := resolver.LookupIP(ctx, "ip", host)
	duration := time.Since(start)

	return Result{
		Resolver: resolverAddr,
		IPs:      ips,
		Duration: duration,
		Err:      err,
	}
}
