// Package traceroute measures per-hop latency by sending ICMP echo requests
// with increasing TTL values (IPv4 only).
//
// The backend differs by platform:
//
//   - Windows uses the ICMP API (IcmpSendEcho in iphlpapi.dll), which needs
//     no elevation or firewall changes.
//   - Linux and macOS use raw ICMP sockets, which need root or, on Linux,
//     CAP_NET_RAW (setcap). Callers should check CanTraceroute and degrade
//     gracefully (skip this panel, DNS-only results) — see
//     internal/diagnostic.
//
// The split is deliberate. In testing on Windows, a raw socket received the
// destination's echo reply but no intermediate "time exceeded" messages, even
// when elevated.
package traceroute

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"
)

// NoReply is the Hop.Address of a hop with no responding address.
const NoReply = "*"

// Defaults used for zero-valued Options fields.
const (
	DefaultMaxHops = 30
	DefaultProbes  = 3
	DefaultTimeout = 2 * time.Second
)

const maxTTL = 255

var (
	// ErrNoPrivilege reports that the process lacks the privileges raw ICMP
	// traceroute needs. It is never returned on Windows.
	ErrNoPrivilege = errors.New("traceroute requires elevated privileges (root, or CAP_NET_RAW on Linux)")

	// ErrUnreachable marks a hop that reported the destination unreachable.
	ErrUnreachable = errors.New("destination unreachable")

	// ErrProbeFailed marks a hop whose probe failed for a reason other than
	// silence, such as the OS running out of resources.
	ErrProbeFailed = errors.New("probe failed")
)

// Probe is the outcome of one echo request. A silent probe has Address
// NoReply and a nil Err.
type Probe struct {
	Address string // responding IP, or NoReply
	// RTT is meaningful only when Address is set. Windows reports whole
	// milliseconds, so a fast reply can have an RTT of zero.
	RTT   time.Duration
	Final bool // the destination itself answered
	// Err matches ErrUnreachable or ErrProbeFailed, and is nil otherwise.
	Err error
}

// Hop summarizes the probes sent with one TTL value.
type Hop struct {
	TTL int
	// Address is the most frequent responder, since load balancing can make
	// several routers answer for one TTL. It is NoReply if none answered.
	Address string
	RTT     time.Duration // median over the answered probes
	Final   bool          // the destination itself answered
	// Err matches ErrUnreachable if any probe reported that, or
	// ErrProbeFailed if a probe failed and none was answered normally. It is
	// nil otherwise; check Probes for partial failures.
	Err    error
	Probes []Probe // in the order sent
}

// Options tunes a trace. Zero values select the defaults.
type Options struct {
	MaxHops int
	Probes  int           // per hop
	Timeout time.Duration // per probe
}

// probeFunc sends a single probe. done reports that no further TTLs should be
// tried; err aborts the whole trace.
type probeFunc func(ctx context.Context, ttl int, timeout time.Duration) (probe Probe, done bool, err error)

// Trace probes each TTL several times, starting at 1, until the destination
// answers, a hop reports it unreachable, or MaxHops is reached. A probe that
// fails is recorded in its Err and the trace continues. If Trace itself
// returns an error, the hops completed so far come with it.
//
// Silent probes each cost a full Timeout, so a destination that never answers
// can take MaxHops × Probes × Timeout. On Windows, cancellation takes effect
// only after the probe in flight returns, and Windows can stretch timeouts
// shorter than about 500ms.
func Trace(ctx context.Context, host string, opts Options) ([]Hop, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return nil, fmt.Errorf("resolve %q: %w", host, err)
	}

	probe, closeProber, err := newProber(ctx, ips[0].To4())
	if err != nil {
		return nil, err
	}
	defer closeProber()

	return run(ctx, probe, opts)
}

func run(ctx context.Context, probe probeFunc, opts Options) ([]Hop, error) {
	if opts.MaxHops <= 0 {
		opts.MaxHops = DefaultMaxHops
	}
	if opts.Probes <= 0 {
		opts.Probes = DefaultProbes
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}

	var hops []Hop
	for ttl := 1; ttl <= min(opts.MaxHops, maxTTL); ttl++ {
		var probes []Probe
		done := false
		for range opts.Probes {
			if err := ctx.Err(); err != nil {
				return hops, err
			}
			p, last, err := probe(ctx, ttl, opts.Timeout)
			if err != nil {
				return hops, err
			}
			probes = append(probes, p)
			done = done || last
		}
		hops = append(hops, summarize(ttl, probes))
		if done {
			break
		}
	}
	return hops, nil
}

func summarize(ttl int, probes []Probe) Hop {
	hop := Hop{TTL: ttl, Address: NoReply, Probes: probes}
	for _, p := range probes {
		hop.Final = hop.Final || p.Final
		if errors.Is(p.Err, ErrUnreachable) {
			hop.Err = p.Err
		}
	}

	// If the destination answered, only its replies describe the hop.
	var addresses []string
	var rtts []time.Duration
	for _, p := range probes {
		if p.Address != NoReply && p.Final == hop.Final && !errors.Is(p.Err, ErrProbeFailed) {
			addresses = append(addresses, p.Address)
			rtts = append(rtts, p.RTT)
		}
	}
	if len(addresses) > 0 {
		hop.Address = mostFrequent(addresses)
		hop.RTT = median(rtts)
		return hop
	}

	// Nothing was answered normally, so surface any failure.
	for _, p := range probes {
		if !errors.Is(p.Err, ErrProbeFailed) {
			continue
		}
		if hop.Err == nil {
			hop.Err = p.Err
		}
		if p.Address != NoReply {
			hop.Address, hop.RTT = p.Address, p.RTT
			break
		}
	}
	return hop
}

// mostFrequent returns the most common value of a non-empty slice, preferring
// the earliest on a tie.
func mostFrequent(values []string) string {
	counts := make(map[string]int)
	for _, v := range values {
		counts[v]++
	}
	best := values[0]
	for _, v := range values {
		if counts[v] > counts[best] {
			best = v
		}
	}
	return best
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
