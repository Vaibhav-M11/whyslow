package tui

import (
	"net"
	"time"

	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/runner"
	"github.com/Vaibhav-M11/whyslow/internal/traceroute"
)

type lookupKey struct{ host, resolver string }

// progress is what is known about a run so far. It is built only from the
// runner's events, and replaced by the Report once that arrives.
type progress struct {
	target    string
	targetIP  net.IP
	hosts     []string
	resolvers []string

	lookups map[lookupKey]dns.Result
	dnsDone bool
	dnsNote string

	hops      []traceroute.Hop
	traceDone bool
	traceStop traceroute.StopReason
	traceNote string
	// lastTrace is when the trace last reported something, or the run started.
	lastTrace time.Time
}

func newProgress(target string, hosts, resolvers []string, start time.Time) progress {
	return progress{
		target:    target,
		hosts:     hosts,
		resolvers: resolvers,
		lookups:   make(map[lookupKey]dns.Result),
		lastTrace: start,
	}
}

// apply records one event that arrived at the given time. Events of a type it
// does not know are ignored.
func (p *progress) apply(event runner.Event, at time.Time) {
	switch e := event.(type) {
	case runner.LookupDone:
		p.lookups[lookupKey{e.Host, e.Result.Resolver}] = e.Result
	case runner.DNSDone:
		p.dnsDone, p.dnsNote = true, e.Note
	case runner.TargetResolved:
		p.targetIP, p.lastTrace = e.IP, at
	case runner.HopDone:
		p.hops, p.lastTrace = append(p.hops, e.Hop), at
	case runner.TraceDone:
		p.traceDone, p.traceStop, p.traceNote = true, e.Stop, e.Note
	}
}

// replaceWith takes the finished Report as the authoritative record.
func (p *progress) replaceWith(r runner.Report) {
	p.targetIP = r.TargetIP
	p.lookups = make(map[lookupKey]dns.Result)
	for _, l := range r.Lookups {
		for _, result := range l.Results {
			p.lookups[lookupKey{l.Host, result.Resolver}] = result
		}
	}
	p.dnsDone, p.dnsNote = true, r.DNSNote
	p.hops = r.Hops
	p.traceDone, p.traceStop, p.traceNote = true, r.TraceStop, r.TraceNote
}

// measured counts the lookups that have a result.
func (p progress) measured() int {
	n := 0
	for _, result := range p.lookups {
		if !result.Unmeasured {
			n++
		}
	}
	return n
}
