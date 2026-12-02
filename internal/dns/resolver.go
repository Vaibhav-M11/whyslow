// Package dns times lookups through the OS, against its configured DNS
// servers, and against public resolvers (1.1.1.1, 8.8.8.8) to flag DNS as a
// bottleneck.
package dns

import (
	"context"
	"net"
	"slices"
	"time"
)

// Sentinel resolver addresses for the machine's own DNS setup.
const (
	// SystemResolver looks names up through the OS, as most applications do.
	// The OS may answer from its cache, as Windows does for repeat lookups,
	// so these timings show how fast a repeat lookup is and are not
	// comparable with those of other resolvers.
	SystemResolver = ""

	// ConfiguredResolver sends queries from Go to the DNS servers the OS is
	// configured with. This bypasses the Windows DNS Client cache, making it
	// the one to compare with public resolvers. It also skips any Windows
	// name resolution policy, such as VPN-specific rules.
	//
	// A local caching server, such as systemd-resolved on Linux, still
	// answers from its cache. If the first configured server is silent, a
	// sample can time out before Go tries the next one.
	ConfiguredResolver = "configured"
)

// Well-known public resolvers, as "host:port" addresses suitable for
// Lookup.
const (
	Cloudflare = "1.1.1.1:53"
	Google     = "8.8.8.8:53"
)

// Defaults used for zero-valued Options fields.
const (
	DefaultSamples = 3
	DefaultTimeout = 5 * time.Second
)

// Options tunes a lookup. Zero values select the defaults.
type Options struct {
	Samples int           // lookups per resolver
	Timeout time.Duration // per sample
}

// Sample is the outcome of a single timed lookup.
type Sample struct {
	IPs      []net.IP
	Duration time.Duration
	Err      error
}

// Result summarizes the samples taken against one resolver.
type Result struct {
	Resolver string
	IPs      []net.IP // from the first successful sample
	// Duration is the median of the successful samples, or zero if none
	// succeeded.
	Duration time.Duration
	Samples  []Sample // in the order taken
	// Err is the last failure if no sample succeeded, and nil otherwise.
	// Check Samples for partial failures.
	Err error
	// Unmeasured means the context ended before any sample finished, so there
	// is nothing to report, not even a failure. A sample cut off by the
	// context is discarded rather than counted as a failed lookup.
	Unmeasured bool
}

// Lookup resolves host against each of the given resolver addresses,
// sampling each one several times in sequence. A resolver address is
// SystemResolver, ConfiguredResolver, or a "host:port" address such as
// Cloudflare or Google. Results are returned in the same order as
// resolvers.
func Lookup(ctx context.Context, host string, resolvers []string, opts Options) []Result {
	results := make([]Result, len(resolvers))
	for i, resolverAddr := range resolvers {
		results[i] = lookupOne(ctx, host, resolverAddr, opts)
	}
	return results
}

func lookupOne(ctx context.Context, host, resolverAddr string, opts Options) Result {
	if opts.Samples <= 0 {
		opts.Samples = DefaultSamples
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}

	resolver := newResolver(resolverAddr)
	result := Result{Resolver: resolverAddr}
	var succeeded []time.Duration
	for range opts.Samples {
		if ctx.Err() != nil {
			break
		}
		s := takeSample(ctx, resolver, host, opts.Timeout)
		if s.Err != nil && ctx.Err() != nil {
			break // cut off by the context, not a failure of the resolver
		}
		result.Samples = append(result.Samples, s)
		if s.Err != nil {
			result.Err = s.Err
		} else {
			if len(succeeded) == 0 {
				result.IPs = s.IPs
			}
			succeeded = append(succeeded, s.Duration)
		}
	}

	result.Unmeasured = len(result.Samples) == 0
	if len(succeeded) > 0 {
		result.Duration = median(succeeded)
		result.Err = nil
	}
	return result
}

func newResolver(resolverAddr string) *net.Resolver {
	switch resolverAddr {
	case SystemResolver:
		return &net.Resolver{}
	case ConfiguredResolver:
		return &net.Resolver{PreferGo: true}
	}
	return &net.Resolver{
		PreferGo: true,
		// Only the server is overridden. Passing network through keeps the
		// standard behavior: UDP first, TCP if the answer is truncated.
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, resolverAddr)
		},
	}
}

func takeSample(ctx context.Context, resolver *net.Resolver, host string, timeout time.Duration) Sample {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	ips, err := resolver.LookupIP(ctx, "ip", host)
	return Sample{IPs: ips, Duration: time.Since(start), Err: err}
}

// median returns the middle value of a non-empty slice, averaging the two
// middle values when there is an even number.
func median(durations []time.Duration) time.Duration {
	sorted := slices.Sorted(slices.Values(durations))
	middle := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[middle]
	}
	return (sorted[middle-1] + sorted[middle]) / 2
}
