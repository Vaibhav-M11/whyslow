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
	"time"
)

// NoReply is the Hop.Address of a hop with no responding address.
const NoReply = "*"

// Defaults used for zero-valued Options fields.
const (
	DefaultMaxHops = 30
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

// Hop is the result of the probe sent with one TTL value. A silent hop has
// Address NoReply and a nil Err.
type Hop struct {
	TTL     int
	Address string // responding IP, or NoReply
	// RTT is meaningful only when Address is set. Windows reports whole
	// milliseconds, so a fast reply can have an RTT of zero.
	RTT   time.Duration
	Final bool // the destination itself answered
	// Err matches ErrUnreachable or ErrProbeFailed, and is nil otherwise.
	Err error
}

// Options tunes a trace. Zero values select the defaults.
type Options struct {
	MaxHops int
	Timeout time.Duration // per hop
}

// probeFunc probes a single TTL. done reports that no further TTLs should be
// tried; err aborts the whole trace.
type probeFunc func(ctx context.Context, ttl int, timeout time.Duration) (hop Hop, done bool, err error)

// Trace sends one probe per TTL, starting at 1, until the destination
// answers, a hop reports it unreachable, or MaxHops is reached. A probe that
// fails is recorded in its Hop.Err and the trace continues. If Trace itself
// returns an error, the hops completed so far come with it.
//
// On Windows, cancellation takes effect only after the probe in flight returns,
// and Windows can stretch timeouts shorter than about 500ms.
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
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}

	var hops []Hop
	for ttl := 1; ttl <= min(opts.MaxHops, maxTTL); ttl++ {
		if err := ctx.Err(); err != nil {
			return hops, err
		}
		hop, done, err := probe(ctx, ttl, opts.Timeout)
		if err != nil {
			return hops, err
		}
		hops = append(hops, hop)
		if done {
			break
		}
	}
	return hops, nil
}
