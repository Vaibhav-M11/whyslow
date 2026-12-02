// Package runner runs the DNS benchmark and the traceroute together and
// diagnoses the result. It does no presentation, so the plain-text output and
// the TUI can share it.
package runner

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/Vaibhav-M11/whyslow/internal/diagnostic"
	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/traceroute"
)

// DefaultTarget is traced when the user names none. It is an address rather
// than a hostname so that the route does not depend on DNS working, and it
// answers ICMP reliably, which many websites do not.
const DefaultTarget = "8.8.8.8"

const resolveTimeout = 5 * time.Second

// DefaultDNSBudget bounds the whole DNS benchmark. A dead DNS server needs
// 15s to time out one hostname, so this leaves room for that plus slower
// resolvers, while keeping the wait about as long as the trace's.
const DefaultDNSBudget = 30 * time.Second

// Resolvers are compared in every run, in the order of Report.Lookups
// results. SystemResolver is left out because the diagnosis ignores it.
var Resolvers = []string{dns.ConfiguredResolver, dns.Cloudflare, dns.Google}

// Report is everything measured in one run, and what it means.
type Report struct {
	Target   string
	TargetIP net.IP // nil if the trace did not get as far as resolving it

	Resolvers []string
	Lookups   []diagnostic.HostLookup
	// DNSNote says when the benchmark ran out of time and some lookups were
	// left unmeasured. It is empty otherwise.
	DNSNote string

	// Hops is empty if the trace was skipped. TraceNote says why, or why the
	// trace ended before the destination answered. It is empty when the
	// destination answered. TraceStop is the machine-readable reason.
	Hops      []traceroute.Hop
	TraceStop traceroute.StopReason
	TraceNote string

	Diagnosis diagnostic.Diagnosis
}

// Runner holds the measurements it depends on, so tests can replace them.
type Runner struct {
	// DNSBudget bounds the DNS benchmark. Zero means DefaultDNSBudget.
	DNSBudget time.Duration

	// Lookup must return one result per resolver, as dns.Lookup does.
	Lookup        func(ctx context.Context, host string, resolvers []string, opts dns.Options) []dns.Result
	CanTraceroute func() bool
	ResolveTarget func(ctx context.Context, target string) (net.IP, error)
	// Trace must call opts.OnHop as traceroute.Trace does.
	Trace func(ctx context.Context, host string, opts traceroute.Options) (traceroute.Result, error)
}

// New returns a Runner that measures for real.
func New() *Runner {
	return &Runner{
		Lookup:        dns.Lookup,
		CanTraceroute: traceroute.CanTraceroute,
		ResolveTarget: resolveIPv4,
		Trace:         traceroute.Trace,
	}
}

func resolveIPv4(ctx context.Context, target string) (net.IP, error) {
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", target)
	if err != nil {
		return nil, err
	}
	return ips[0], nil
}

// Run measures DNS and traces the route to target at the same time, then
// diagnoses both. If the trace cannot run, it is skipped and the diagnosis
// rests on DNS alone. The error is non-nil only if ctx ends first.
//
// onEvent, if not nil, is called with progress as it happens; see Event for
// what it can rely on. It must return promptly: measuring waits for it, and
// the time it takes counts against the DNS and trace budgets.
func (r *Runner) Run(ctx context.Context, target string, onEvent func(Event)) (Report, error) {
	report := Report{Target: target, Resolvers: Resolvers}
	events := &emitter{onEvent: onEvent}

	// The two goroutines write different fields of report.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		report.Lookups = r.lookupAll(ctx, events)
		// A cancelled run did not run out of time.
		if ctx.Err() == nil {
			report.DNSNote = r.dnsNote(report.Lookups)
		}
		events.emit(DNSDone{Note: report.DNSNote})
	}()
	go func() {
		defer wg.Done()
		r.traceTarget(ctx, &report, events)
	}()
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return report, err
	}
	report.Diagnosis = diagnostic.Diagnose(report.Lookups, report.Hops)
	return report, nil
}

func (r *Runner) dnsBudget() time.Duration {
	if r.DNSBudget > 0 {
		return r.DNSBudget
	}
	return DefaultDNSBudget
}

// lookupAll measures every benchmark hostname within the DNS budget. The
// hostnames run side by side, so one dead resolver costs one hostname's
// timeouts (15s), not the sum of all of them (2 minutes). One by one, the
// budget ran out after 2 of 8 hostnames and the dead server went undiagnosed;
// side by side, all 8 were measured and it was reported. Lookups the budget
// cuts off come back Unmeasured.
//
// The cost is a few milliseconds of queueing: on the development network the
// router's median read 11–14ms, against 5–6ms with one lookup at a time, and
// public resolvers 1–3ms higher. That is far below the diagnostic thresholds.
func (r *Runner) lookupAll(ctx context.Context, events *emitter) []diagnostic.HostLookup {
	ctx, cancel := context.WithTimeout(ctx, r.dnsBudget())
	defer cancel()

	lookups := make([]diagnostic.HostLookup, len(dns.BenchmarkHosts))
	var wg sync.WaitGroup
	for i, host := range dns.BenchmarkHosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// One resolver at a time, so each result is reported as it arrives.
			results := make([]dns.Result, len(Resolvers))
			for j, resolver := range Resolvers {
				results[j] = r.Lookup(ctx, host, []string{resolver}, dns.Options{})[0]
				events.emit(LookupDone{Host: host, Result: results[j]})
			}
			lookups[i] = diagnostic.HostLookup{Host: host, Results: results}
		}()
	}
	wg.Wait()
	return lookups
}

func (r *Runner) dnsNote(lookups []diagnostic.HostLookup) string {
	total, unmeasured := 0, 0
	for _, l := range lookups {
		for _, result := range l.Results {
			total++
			if result.Unmeasured {
				unmeasured++
			}
		}
	}
	if unmeasured == 0 {
		return ""
	}
	return fmt.Sprintf("DNS measurement stopped at its %v time limit: %d of %d lookups were not measured.", r.dnsBudget(), unmeasured, total)
}

func (r *Runner) traceTarget(ctx context.Context, report *Report, events *emitter) {
	// Deferred so that every way out reports the end of the trace.
	defer func() { events.emit(TraceDone{Stop: report.TraceStop, Note: report.TraceNote}) }()

	if !r.CanTraceroute() {
		report.TraceNote = "Traceroute skipped: it needs raw ICMP sockets, which require root or, on Linux, CAP_NET_RAW " +
			"(run with sudo, or grant it with setcap cap_net_raw+ep on the binary). The diagnosis uses DNS only."
		return
	}

	ip, err := r.ResolveTarget(ctx, report.Target)
	if err != nil {
		if ctx.Err() == nil {
			report.TraceNote = fmt.Sprintf("Traceroute skipped: could not find an IPv4 address for %q (%v). The diagnosis uses DNS only.", report.Target, err)
		}
		return
	}
	report.TargetIP = ip
	events.emit(TargetResolved{IP: ip})

	res, err := r.Trace(ctx, ip.String(), traceroute.Options{
		OnHop: func(hop traceroute.Hop) { events.emit(HopDone{Hop: hop}) },
	})
	report.Hops = res.Hops
	report.TraceStop = res.Stop
	switch {
	case err != nil && ctx.Err() == nil:
		report.TraceNote = fmt.Sprintf("Traceroute stopped early: %v", err)
	case err == nil:
		report.TraceNote = stopNote(res.Stop)
	}
}

// stopNote explains a trace that ended without the destination answering. It
// quotes the default limits, which are the ones Run uses.
func stopNote(stop traceroute.StopReason) string {
	switch stop {
	case traceroute.StopSilence:
		return fmt.Sprintf("Traceroute stopped after %d hops in a row without an answer. "+
			"Networks often filter ICMP at their edge, so the destination may be reachable but not measurable.",
			traceroute.DefaultMaxSilentHops)
	case traceroute.StopBudget:
		return fmt.Sprintf("Traceroute stopped at its %v time limit.", traceroute.DefaultBudget)
	case traceroute.StopMaxHops:
		return fmt.Sprintf("Traceroute reached its %d-hop limit without an answer from the destination.", traceroute.DefaultMaxHops)
	case traceroute.StopUnreachable:
		return "A router reported the destination unreachable."
	}
	return ""
}
