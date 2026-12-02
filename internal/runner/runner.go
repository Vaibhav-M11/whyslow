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

	"whyslow/internal/diagnostic"
	"whyslow/internal/dns"
	"whyslow/internal/traceroute"
)

// DefaultTarget is traced when the user names none. It is an address rather
// than a hostname so that the route does not depend on DNS working, and it
// answers ICMP reliably, which many websites do not.
const DefaultTarget = "8.8.8.8"

const resolveTimeout = 5 * time.Second

// Resolvers are compared in every run, in the order of Report.Lookups
// results. SystemResolver is left out because the diagnosis ignores it.
var Resolvers = []string{dns.ConfiguredResolver, dns.Cloudflare, dns.Google}

// Report is everything measured in one run, and what it means.
type Report struct {
	Target   string
	TargetIP net.IP // nil if the trace did not get as far as resolving it

	Resolvers []string
	Lookups   []diagnostic.HostLookup

	// Hops is empty if the trace was skipped. TraceNote then says why, or,
	// if the trace stopped early, explains that instead.
	Hops      []traceroute.Hop
	TraceNote string

	Diagnosis diagnostic.Diagnosis
}

// Runner holds the measurements it depends on, so tests can replace them.
type Runner struct {
	Lookup        func(ctx context.Context, host string, resolvers []string, opts dns.Options) []dns.Result
	CanTraceroute func() bool
	ResolveTarget func(ctx context.Context, target string) (net.IP, error)
	Trace         func(ctx context.Context, host string, opts traceroute.Options) ([]traceroute.Hop, error)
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
func (r *Runner) Run(ctx context.Context, target string) (Report, error) {
	report := Report{Target: target, Resolvers: Resolvers}

	// The two goroutines write different fields of report.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		report.Lookups = r.lookupAll(ctx)
	}()
	go func() {
		defer wg.Done()
		r.traceTarget(ctx, &report)
	}()
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return report, err
	}
	report.Diagnosis = diagnostic.Diagnose(report.Lookups, report.Hops)
	return report, nil
}

func (r *Runner) lookupAll(ctx context.Context) []diagnostic.HostLookup {
	lookups := make([]diagnostic.HostLookup, 0, len(dns.BenchmarkHosts))
	for _, host := range dns.BenchmarkHosts {
		lookups = append(lookups, diagnostic.HostLookup{
			Host:    host,
			Results: r.Lookup(ctx, host, Resolvers, dns.Options{}),
		})
	}
	return lookups
}

func (r *Runner) traceTarget(ctx context.Context, report *Report) {
	if !r.CanTraceroute() {
		report.TraceNote = "Traceroute skipped: it needs raw ICMP sockets, which require root or, on Linux, CAP_NET_RAW " +
			"(run with sudo, or grant it with setcap cap_net_raw+ep on the binary). The diagnosis uses DNS only."
		return
	}

	ip, err := r.ResolveTarget(ctx, report.Target)
	if err != nil {
		report.TraceNote = fmt.Sprintf("Traceroute skipped: could not find an IPv4 address for %q (%v). The diagnosis uses DNS only.", report.Target, err)
		return
	}
	report.TargetIP = ip

	hops, err := r.Trace(ctx, ip.String(), traceroute.Options{})
	report.Hops = hops
	if err != nil && ctx.Err() == nil {
		report.TraceNote = fmt.Sprintf("Traceroute stopped early: %v", err)
	}
}
