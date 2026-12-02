// Package diagnostic turns dns and traceroute measurements into a verdict on
// why the connection is slow.
//
// It has no I/O of its own: Diagnose takes results that the caller has
// already collected. A missing measurement, such as a traceroute that could
// not run for lack of privileges or DNS lookups that ran out of time, is
// reported in Diagnosis.Gaps. It is never treated as a pass, and never as a
// failure.
//
// The thresholds below are judgment calls. They are far from the values seen
// on a healthy network (see docs/dns-timing.md), but they have not been tuned
// against slow ones.
//
// Considered and dropped: flagging an unusually long path by hop count. Whether
// a hop count is unusual depends on how far away the destination is, which
// takes IP geolocation data, either a database built into the binary or a
// network lookup. Both conflict with shipping one dependency-free binary.
package diagnostic

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/traceroute"
)

const (
	// SlowLookup is the time above which a lookup, like a failed one, counts
	// as slow. It is exported so that views can highlight such lookups.
	SlowLookup = 100 * time.Millisecond
	// Fewer benchmark hostnames than this cannot establish "most of them".
	minHosts = 3

	// A hop is flagged when the delay it adds is at least this much and is
	// still present at the next hopPersistence answering hops. Routers often
	// answer ICMP slowly, so a spike that later hops do not share is ignored.
	hopStep        = 50 * time.Millisecond
	hopPersistence = 2

	// The route is flagged when the destination's round trip is at least
	// routingMinRTT and at least routingRatio times that of the slowest
	// answering hop before it. Each hop's RTT already includes every earlier
	// hop, so the two are compared directly rather than summed.
	routingMinRTT = 100 * time.Millisecond
	routingRatio  = 2
)

// Verdict is the diagnosed cause of slowness. The zero value is Inconclusive.
type Verdict int

const (
	// Inconclusive means the data cannot say. See Diagnosis.Gaps.
	Inconclusive Verdict = iota
	// Healthy means every check ran and none found a problem.
	Healthy
	// DNSBound means the configured DNS server is slow while public
	// resolvers are not.
	DNSBound
	// HopLatencyBound means a specific hop adds delay that persists along
	// the rest of the path.
	HopLatencyBound
	// RoutingBound means the destination is far slower than any hop on the
	// way to it explains, so the delay builds up where hops do not answer.
	RoutingBound
)

func (v Verdict) String() string {
	switch v {
	case Healthy:
		return "healthy"
	case DNSBound:
		return "DNS-bound"
	case HopLatencyBound:
		return "hop-latency-bound"
	case RoutingBound:
		return "routing-bound"
	}
	return "inconclusive"
}

// HostLookup holds the results of looking up one benchmark hostname (see
// dns.BenchmarkHosts) through each resolver.
type HostLookup struct {
	Host    string
	Results []dns.Result
}

// Finding is one problem found, with a description for the user.
type Finding struct {
	Verdict Verdict
	Summary string
	// HopTTL is the flagged hop for HopLatencyBound, and zero otherwise.
	HopTTL int
}

// Diagnosis is the outcome of Diagnose.
type Diagnosis struct {
	// Verdict is that of the first finding, or else Healthy if nothing is
	// missing, or Inconclusive.
	Verdict Verdict
	// Findings lists every problem found, in the order DNS, hop, routing.
	// DNS comes first because a DNS server is the cheapest cause to fix.
	Findings []Finding
	// Gaps lists what could not be checked or explained.
	Gaps []string
}

// Diagnose combines DNS results across the benchmark hostnames with the hops
// of one traceroute run. Pass nil hops if no trace was run. Lookups through
// dns.SystemResolver are ignored because the OS cache makes them
// incomparable with the other resolvers.
func Diagnose(lookups []HostLookup, hops []traceroute.Hop) Diagnosis {
	var d Diagnosis

	dnsFinding, dnsGaps := analyzeDNS(lookups)
	hopFinding, routeFinding, routeGaps := analyzeRoute(hops)
	for _, f := range []*Finding{dnsFinding, hopFinding, routeFinding} {
		if f != nil {
			d.Findings = append(d.Findings, *f)
		}
	}
	d.Gaps = append(dnsGaps, routeGaps...)

	switch {
	case len(d.Findings) > 0:
		d.Verdict = d.Findings[0].Verdict
	case len(d.Gaps) == 0:
		d.Verdict = Healthy
	}
	return d
}

// resolverStats counts one resolver's results across the benchmark hostnames.
// Unmeasured results are counted apart from failures: a lookup that never got
// to run says nothing about the resolver.
type resolverStats struct {
	total      int
	unmeasured int
	slow       int // failed, or slower than SlowLookup; among the measured
	failed     int // among the measured
}

func (s resolverStats) measured() int { return s.total - s.unmeasured }

// mostlyUnmeasured is true when over half the results are missing, which is
// too many to judge the resolver by the rest.
func (s resolverStats) mostlyUnmeasured() bool { return 2*s.unmeasured > s.total }
func (s resolverStats) mostlySlow() bool       { return 2*s.slow > s.measured() }
func (s resolverStats) usable() bool           { return 2*s.failed < s.measured() }

func analyzeDNS(lookups []HostLookup) (finding *Finding, gaps []string) {
	stats := make(map[string]*resolverStats)
	for _, l := range lookups {
		for _, r := range l.Results {
			if r.Resolver == dns.SystemResolver {
				continue
			}
			s := stats[r.Resolver]
			if s == nil {
				s = &resolverStats{}
				stats[r.Resolver] = s
			}
			s.total++
			switch {
			case r.Unmeasured:
				s.unmeasured++
			case r.Err != nil:
				s.failed++
				s.slow++
			case r.Duration > SlowLookup:
				s.slow++
			}
		}
	}

	configured := stats[dns.ConfiguredResolver]
	switch {
	case configured == nil || configured.total < minHosts:
		return nil, []string{fmt.Sprintf("DNS was not checked: it needs results for at least %d benchmark hostnames from the configured DNS server.", minHosts)}
	case configured.mostlyUnmeasured() || configured.measured() < minHosts:
		return nil, []string{fmt.Sprintf("DNS was not checked: only %d of %d hostnames were measured through your DNS server before time ran out, too few to judge it.",
			configured.measured(), configured.total)}
	case !configured.mostlySlow():
		return nil, nil
	}

	var fast, slow, unknown []string
	for resolver, s := range stats {
		switch {
		case resolver == dns.ConfiguredResolver:
		case s.mostlyUnmeasured():
			unknown = append(unknown, resolver)
		case !s.usable():
		case s.mostlySlow():
			slow = append(slow, resolver)
		default:
			fast = append(fast, resolver)
		}
	}
	sort.Strings(fast)
	sort.Strings(slow)

	switch {
	case len(fast) > 0:
		best := fast[0]
		for _, r := range fast {
			if stats[r].slow < stats[best].slow {
				best = r
			}
		}
		summary := fmt.Sprintf("Your DNS server is slow: lookups through it failed or took over %v for %d of %d benchmark hostnames, while %s did so for only %d of %d. Switching DNS server should help.",
			SlowLookup, configured.slow, configured.measured(),
			resolverName(best), stats[best].slow, stats[best].measured())
		if configured.unmeasured > 0 {
			summary += fmt.Sprintf(" (%d more hostnames were not measured.)", configured.unmeasured)
		}
		return &Finding{Verdict: DNSBound, Summary: summary}, nil
	case len(unknown) > 0:
		return nil, []string{"Your DNS server looks slow, but the public resolvers were not measured enough to compare it with."}
	case len(slow) > 0:
		return nil, []string{"DNS is slow through every resolver tried, which points at the network rather than the DNS server."}
	}
	return nil, []string{"Your DNS server looks slow, but no public resolver answered, so it could not be compared."}
}

func resolverName(address string) string {
	switch address {
	case dns.Cloudflare:
		return "Cloudflare (1.1.1.1)"
	case dns.Google:
		return "Google (8.8.8.8)"
	}
	return address
}

// answered is a hop that gave a normal reply.
type answered struct {
	ttl     int
	address string
	rtt     time.Duration
	final   bool
}

func analyzeRoute(hops []traceroute.Hop) (hopFinding, routeFinding *Finding, gaps []string) {
	if len(hops) == 0 {
		return nil, nil, []string{"The route was not checked because no traceroute was run."}
	}

	var path []answered
	unreachableAt := 0
	for _, h := range hops {
		if errors.Is(h.Err, traceroute.ErrUnreachable) {
			unreachableAt = h.TTL
		}
		if h.Address != traceroute.NoReply && h.Err == nil {
			path = append(path, answered{h.TTL, h.Address, h.RTT, h.Final})
		}
	}

	hopFinding = persistentStep(path)

	var destination *answered
	var slowestBefore *answered
	for i := range path {
		switch {
		case path[i].final:
			destination = &path[i]
		case slowestBefore == nil || path[i].rtt > slowestBefore.rtt:
			slowestBefore = &path[i]
		}
	}
	switch {
	case destination == nil && unreachableAt > 0:
		gaps = append(gaps, fmt.Sprintf("Hop %d reported the destination unreachable, so its round trip time was not checked.", unreachableAt))
	case destination == nil:
		gaps = append(gaps, "The destination did not answer the traceroute, so its round trip time was not checked.")
	case slowestBefore == nil:
		gaps = append(gaps, "No hop before the destination answered, so the route could not be compared.")
	case destination.rtt >= routingMinRTT && destination.rtt >= routingRatio*slowestBefore.rtt:
		routeFinding = &Finding{
			Verdict: RoutingBound,
			Summary: fmt.Sprintf("The destination takes %v to answer, but no hop before it takes more than %v (hop %d). The delay builds up where hops do not answer, in the path beyond the last visible router.",
				destination.rtt, slowestBefore.rtt, slowestBefore.ttl),
		}
	}
	return hopFinding, routeFinding, gaps
}

// persistentStep returns the hop that adds the most delay that is still
// present at the next hopPersistence answering hops, if it is large enough.
// The destination is not considered, since nothing follows it to confirm
// the delay persists.
func persistentStep(path []answered) *Finding {
	var best *answered
	var bestStep, bestBefore time.Duration
	for i, p := range path {
		later := path[i+1:]
		if p.final || len(later) == 0 {
			continue
		}
		later = later[:min(len(later), hopPersistence)]

		remaining := p.rtt
		for _, q := range later {
			remaining = min(remaining, q.rtt)
		}
		var before time.Duration
		if i > 0 {
			before = path[i-1].rtt
		}
		if step := remaining - before; step >= hopStep && step > bestStep {
			best, bestStep, bestBefore = &path[i], step, before
		}
	}
	if best == nil {
		return nil
	}
	return &Finding{
		Verdict: HopLatencyBound,
		HopTTL:  best.ttl,
		Summary: fmt.Sprintf("Hop %d (%s) adds about %v that stays for the rest of the path: %v there, against %v at the hop before.",
			best.ttl, best.address, bestStep, best.rtt, bestBefore),
	}
}
