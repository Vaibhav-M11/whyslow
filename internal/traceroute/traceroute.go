// Package traceroute measures per-hop latency by sending ICMP echo requests
// with increasing TTL values (IPv4 only).
//
// The backend differs by platform:
//
//   - Windows uses the ICMP API (IcmpSendEcho in iphlpapi.dll), which needs
//     no elevation.
//   - Linux and macOS use raw ICMP sockets, which need root or, on Linux,
//     CAP_NET_RAW (setcap). Callers should check CanTraceroute and degrade
//     gracefully (skip this panel, DNS-only results) — see
//     internal/diagnostic.
//
// The split is deliberate. In testing, raw ICMP sockets on Windows did not
// deliver intermediate replies, so that platform uses the ICMP API instead.
//
// A trace ends when the destination answers or when it reaches a limit in
// Options: hop count, a run of silent hops, or a time budget. Result.Stop says
// which, so that callers can explain a trace that ended early. Many
// destinations filter ICMP, so ending early is common and is not an error.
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
	DefaultMaxHops       = 30
	DefaultProbes        = 3
	DefaultTimeout       = 2 * time.Second
	DefaultMaxSilentHops = 8
	DefaultBudget        = 30 * time.Second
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
	// MaxSilentHops is how many hops in a row may go unanswered before the
	// trace gives up. Networks commonly filter ICMP at their edge, so silence
	// that continues usually means nothing more will be learned.
	MaxSilentHops int
	// Budget limits the whole trace, whatever the other limits would allow.
	Budget time.Duration
	// OnHop, if set, is called by Trace with each hop as it completes, in TTL
	// order, matching Result.Hops. It runs on the tracing goroutine, so the
	// trace waits for it and the time it takes counts against Budget.
	OnHop func(Hop)
}

// StopReason says why a trace ended where it did.
type StopReason int

const (
	// StopNone means the trace was cut short by an error, which Trace returns.
	StopNone StopReason = iota
	// StopDestination means the destination answered.
	StopDestination
	// StopUnreachable means a hop reported the destination unreachable.
	StopUnreachable
	// StopMaxHops means MaxHops was reached without the destination answering.
	StopMaxHops
	// StopSilence means MaxSilentHops hops in a row went unanswered.
	StopSilence
	// StopBudget means the time Budget ran out.
	StopBudget
)

func (s StopReason) String() string {
	switch s {
	case StopDestination:
		return "destination answered"
	case StopUnreachable:
		return "destination unreachable"
	case StopMaxHops:
		return "hop limit reached"
	case StopSilence:
		return "too many silent hops"
	case StopBudget:
		return "time budget used up"
	}
	return "interrupted"
}

// Result is the outcome of a trace.
type Result struct {
	Hops []Hop
	Stop StopReason
}

// probeFunc sends a single probe. done reports that no further TTLs should be
// tried; err aborts the whole trace.
type probeFunc func(ctx context.Context, ttl int, timeout time.Duration) (probe Probe, done bool, err error)

// Trace probes each TTL several times, starting at 1, until the destination
// answers or one of the limits in Options ends the trace. Result.Stop says
// which. A probe that fails is recorded in its Err and the trace continues. If
// Trace itself returns an error, the hops completed so far come with it.
//
// Running out of Budget is not an error, and the hop in progress is left out.
// So Trace takes at most Budget, plus on Windows up to about half a second:
// cancellation and the budget take effect only after the probe in flight
// returns, and Windows can stretch timeouts shorter than that.
func Trace(ctx context.Context, host string, opts Options) (Result, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return Result{}, fmt.Errorf("resolve %q: %w", host, err)
	}

	probe, closeProber, err := newProber(ctx, ips[0].To4())
	if err != nil {
		return Result{}, err
	}
	defer closeProber()

	return run(ctx, probe, opts)
}

func run(ctx context.Context, probe probeFunc, opts Options) (Result, error) {
	if opts.MaxHops <= 0 {
		opts.MaxHops = DefaultMaxHops
	}
	if opts.Probes <= 0 {
		opts.Probes = DefaultProbes
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.MaxSilentHops <= 0 {
		opts.MaxSilentHops = DefaultMaxSilentHops
	}
	if opts.Budget <= 0 {
		opts.Budget = DefaultBudget
	}

	budgetCtx, cancel := context.WithTimeout(ctx, opts.Budget)
	defer cancel()
	// outOfTime reports an error that is the budget ending, not the caller.
	outOfTime := func() bool { return ctx.Err() == nil && budgetCtx.Err() != nil }

	var hops []Hop
	silent := 0
	for ttl := 1; ttl <= min(opts.MaxHops, maxTTL); ttl++ {
		var probes []Probe
		done := false
		for range opts.Probes {
			if err := budgetCtx.Err(); err != nil {
				if outOfTime() {
					return Result{hops, StopBudget}, nil
				}
				return Result{hops, StopNone}, err
			}
			p, last, err := probe(budgetCtx, ttl, opts.Timeout)
			if err != nil {
				// A probe capped at the context's deadline can time out just
				// before the context notices. Wait, so the cause is clear.
				if errors.Is(err, context.DeadlineExceeded) {
					<-budgetCtx.Done()
				}
				if outOfTime() {
					return Result{hops, StopBudget}, nil
				}
				return Result{hops, StopNone}, err
			}
			probes = append(probes, p)
			done = done || last
		}

		hop := summarize(ttl, probes)
		hops = append(hops, hop)
		if opts.OnHop != nil {
			opts.OnHop(hop)
		}
		if done {
			if errors.Is(hop.Err, ErrUnreachable) {
				return Result{hops, StopUnreachable}, nil
			}
			return Result{hops, StopDestination}, nil
		}

		if hop.Address == NoReply {
			silent++
		} else {
			silent = 0
		}
		if silent >= opts.MaxSilentHops {
			return Result{hops, StopSilence}, nil
		}
	}
	return Result{hops, StopMaxHops}, nil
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
