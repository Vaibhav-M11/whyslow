package diagnostic

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/traceroute"
)

const ms = time.Millisecond

func res(resolver string, d time.Duration) dns.Result {
	return dns.Result{Resolver: resolver, Duration: d}
}

func failed(resolver string) dns.Result {
	return dns.Result{Resolver: resolver, Err: errors.New("lookup timed out")}
}

// bench builds lookups for the benchmark hostnames, with results chosen per
// hostname index.
func bench(results func(i int) []dns.Result) []HostLookup {
	var lookups []HostLookup
	for i, host := range dns.BenchmarkHosts {
		lookups = append(lookups, HostLookup{Host: host, Results: results(i)})
	}
	return lookups
}

// uniform gives every hostname the same timing from each resolver. A zero
// duration omits that resolver.
func uniform(configured, cloudflare, google time.Duration) []HostLookup {
	return bench(func(int) []dns.Result {
		var r []dns.Result
		for _, p := range []struct {
			resolver string
			d        time.Duration
		}{{dns.ConfiguredResolver, configured}, {dns.Cloudflare, cloudflare}, {dns.Google, google}} {
			if p.d != 0 {
				r = append(r, res(p.resolver, p.d))
			}
		}
		return r
	})
}

func hop(ttl int, rtt time.Duration) traceroute.Hop {
	return traceroute.Hop{TTL: ttl, Address: fmt.Sprintf("198.51.100.%d", ttl), RTT: rtt}
}

func silent(ttl int) traceroute.Hop {
	return traceroute.Hop{TTL: ttl, Address: traceroute.NoReply}
}

func destination(ttl int, rtt time.Duration) traceroute.Hop {
	h := hop(ttl, rtt)
	h.Final = true
	return h
}

// path builds hops from per-TTL round trip times, where 0 means no answer and
// the last entry is the destination.
func path(rtts ...time.Duration) []traceroute.Hop {
	var hops []traceroute.Hop
	for i, rtt := range rtts {
		switch {
		case i == len(rtts)-1:
			hops = append(hops, destination(i+1, rtt))
		case rtt == 0:
			hops = append(hops, silent(i+1))
		default:
			hops = append(hops, hop(i+1, rtt))
		}
	}
	return hops
}

// healthyTrace has the shape of a trace to 8.8.8.8 on a working connection.
var healthyTrace = path(2*ms, 3*ms, 4*ms, 6*ms, 3*ms, 4*ms, 5*ms, 0, 0, 6*ms, 6*ms, 6*ms, 5*ms)

func assertVerdict(t *testing.T, got Diagnosis, want Verdict) {
	t.Helper()
	if got.Verdict != want {
		t.Errorf("Verdict = %v, want %v\nfindings: %+v\ngaps: %q", got.Verdict, want, got.Findings, got.Gaps)
	}
}

func hasGap(d Diagnosis, text string) bool {
	for _, g := range d.Gaps {
		if strings.Contains(g, text) {
			return true
		}
	}
	return false
}

func TestBenchmarkSetIsLargeEnough(t *testing.T) {
	if len(dns.BenchmarkHosts) < minHosts {
		t.Fatalf("%d benchmark hostnames, want at least %d", len(dns.BenchmarkHosts), minHosts)
	}
}

func TestDNS(t *testing.T) {
	cases := []struct {
		name    string
		lookups []HostLookup
		want    Verdict
		summary string // expected in the finding
		gap     string // expected in the gaps
	}{
		{
			name:    "fast everywhere",
			lookups: uniform(5*ms, 15*ms, 15*ms),
			want:    Healthy,
		},
		{
			name:    "configured server slow, public resolvers fast",
			lookups: uniform(200*ms, 15*ms, 20*ms),
			want:    DNSBound,
			summary: "for 8 of 8 benchmark hostnames, while Cloudflare (1.1.1.1) did so for only 0 of 8",
		},
		{
			name: "slow only for most hostnames, not half",
			lookups: bench(func(i int) []dns.Result {
				return []dns.Result{res(dns.ConfiguredResolver, slowIf(i < 4)), res(dns.Cloudflare, 15*ms)}
			}),
			want: Healthy,
		},
		{
			name: "slow for just over half",
			lookups: bench(func(i int) []dns.Result {
				return []dns.Result{res(dns.ConfiguredResolver, slowIf(i < 5)), res(dns.Cloudflare, 15*ms)}
			}),
			want:    DNSBound,
			summary: "for 5 of 8",
		},
		{
			name: "a single slow lookup is not enough",
			lookups: bench(func(i int) []dns.Result {
				return []dns.Result{res(dns.ConfiguredResolver, slowIf(i == 0)), res(dns.Cloudflare, 15*ms)}
			}),
			want: Healthy,
		},
		{
			name: "configured server failing counts as slow",
			lookups: bench(func(int) []dns.Result {
				return []dns.Result{failed(dns.ConfiguredResolver), res(dns.Google, 20*ms)}
			}),
			want:    DNSBound,
			summary: "Google (8.8.8.8)",
		},
		{
			name:    "slow public resolvers do not matter if the configured one is fast",
			lookups: uniform(5*ms, 300*ms, 300*ms),
			want:    Healthy,
		},
		{
			name:    "every resolver slow points at the network",
			lookups: uniform(200*ms, 250*ms, 300*ms),
			want:    Inconclusive,
			gap:     "every resolver",
		},
		{
			name: "no public resolver answered, so no comparison",
			lookups: bench(func(int) []dns.Result {
				return []dns.Result{res(dns.ConfiguredResolver, 200*ms), failed(dns.Cloudflare), failed(dns.Google)}
			}),
			want: Inconclusive,
			gap:  "no public resolver answered",
		},
		{
			name: "an unusable public resolver is skipped for a usable one",
			lookups: bench(func(int) []dns.Result {
				return []dns.Result{res(dns.ConfiguredResolver, 200*ms), failed(dns.Cloudflare), res(dns.Google, 20*ms)}
			}),
			want:    DNSBound,
			summary: "Google (8.8.8.8)",
		},
		{
			name: "system resolver results are ignored",
			lookups: bench(func(int) []dns.Result {
				return []dns.Result{res(dns.SystemResolver, 500*time.Microsecond), res(dns.ConfiguredResolver, 200*ms), res(dns.Cloudflare, 15*ms)}
			}),
			want: DNSBound,
		},
		{
			name: "only system resolver results",
			lookups: bench(func(int) []dns.Result {
				return []dns.Result{res(dns.SystemResolver, 500*time.Microsecond)}
			}),
			want: Inconclusive,
			gap:  "DNS was not checked",
		},
		{
			name:    "too few hostnames",
			lookups: uniform(200*ms, 15*ms, 15*ms)[:minHosts-1],
			want:    Inconclusive,
			gap:     "DNS was not checked",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Diagnose(tc.lookups, healthyTrace)
			assertVerdict(t, got, tc.want)
			if tc.summary != "" && (len(got.Findings) == 0 || !strings.Contains(got.Findings[0].Summary, tc.summary)) {
				t.Errorf("findings = %+v, want a summary containing %q", got.Findings, tc.summary)
			}
			if tc.gap != "" && !hasGap(got, tc.gap) {
				t.Errorf("gaps = %q, want one containing %q", got.Gaps, tc.gap)
			}
		})
	}
}

func slowIf(slow bool) time.Duration {
	if slow {
		return 200 * ms
	}
	return 5 * ms
}

func TestRoute(t *testing.T) {
	cases := []struct {
		name    string
		hops    []traceroute.Hop
		want    Verdict
		hopTTL  int
		summary string
		gap     string
	}{
		{
			name: "healthy trace",
			hops: healthyTrace,
			want: Healthy,
		},
		{
			name: "routers answering slowly are ignored",
			// The shape of a trace through WSL: hops 6 and 7 answer slowly
			// but the later ones do not share the delay.
			hops: path(0, 3*ms, 0, 0, 5*ms, 21*ms, 21*ms, 6*ms, 0, 0, 8*ms, 7*ms, 8*ms, 8*ms),
			want: Healthy,
		},
		{
			name: "one hop spiking is ignored",
			hops: path(5*ms, 8*ms, 200*ms, 10*ms, 12*ms, 14*ms),
			want: Healthy,
		},
		{
			name: "a two-hop bump that recovers is ignored",
			hops: path(5*ms, 8*ms, 190*ms, 195*ms, 12*ms, 14*ms),
			want: Healthy,
		},
		{
			name:    "a hop whose delay stays",
			hops:    path(5*ms, 8*ms, 10*ms, 12*ms, 14*ms, 190*ms, 195*ms, 200*ms, 198*ms),
			want:    HopLatencyBound,
			hopTTL:  6,
			summary: "Hop 6 (198.51.100.6) adds about 176ms",
		},
		{
			name:   "the largest persistent step is chosen",
			hops:   path(5*ms, 80*ms, 85*ms, 90*ms, 300*ms, 305*ms, 310*ms, 312*ms),
			want:   HopLatencyBound,
			hopTTL: 5,
		},
		{
			name:   "a slow first hop",
			hops:   path(150*ms, 155*ms, 160*ms, 160*ms),
			want:   HopLatencyBound,
			hopTTL: 1,
		},
		{
			name:    "destination slow past the last router",
			hops:    path(5*ms, 8*ms, 10*ms, 20*ms, 18*ms, 0, 0, 0, 0, 0, 300*ms),
			want:    RoutingBound,
			summary: "no hop before it takes more than 20ms (hop 4)",
		},
		{
			name: "destination slow but under the minimum",
			hops: path(2*ms, 3*ms, 10*ms, 60*ms),
			want: Healthy,
		},
		{
			name: "destination slower but not twice the slowest hop",
			hops: path(5*ms, 40*ms, 80*ms, 100*ms, 150*ms),
			want: Healthy,
		},
		{
			name: "destination did not answer",
			hops: []traceroute.Hop{hop(1, 5*ms), hop(2, 8*ms), silent(3), silent(4)},
			want: Inconclusive,
			gap:  "destination did not answer",
		},
		{
			name: "a persistent step is still found without the destination",
			hops: []traceroute.Hop{hop(1, 5*ms), hop(2, 200*ms), hop(3, 205*ms), hop(4, 210*ms), silent(5)},
			want: HopLatencyBound,
			gap:  "destination did not answer",
		},
		{
			name: "destination reported unreachable",
			hops: []traceroute.Hop{hop(1, 5*ms), {TTL: 2, Address: "198.51.100.2", RTT: 8 * ms, Err: traceroute.ErrUnreachable}},
			want: Inconclusive,
			gap:  "Hop 2 reported the destination unreachable",
		},
		{
			name: "only the destination answered",
			hops: path(0, 0, 400*ms),
			want: Inconclusive,
			gap:  "No hop before the destination answered",
		},
		{
			name: "failed probes are not answers",
			hops: []traceroute.Hop{
				hop(1, 5*ms),
				{TTL: 2, Address: "198.51.100.2", RTT: 900 * ms, Err: traceroute.ErrProbeFailed},
				destination(3, 10*ms),
			},
			want: Healthy,
		},
		{
			name: "no trace",
			hops: nil,
			want: Inconclusive,
			gap:  "no traceroute was run",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Diagnose(uniform(5*ms, 15*ms, 15*ms), tc.hops)
			assertVerdict(t, got, tc.want)
			if tc.hopTTL != 0 && (len(got.Findings) == 0 || got.Findings[0].HopTTL != tc.hopTTL) {
				t.Errorf("findings = %+v, want hop %d flagged", got.Findings, tc.hopTTL)
			}
			if tc.summary != "" && (len(got.Findings) == 0 || !strings.Contains(got.Findings[0].Summary, tc.summary)) {
				t.Errorf("findings = %+v, want a summary containing %q", got.Findings, tc.summary)
			}
			if tc.gap != "" && !hasGap(got, tc.gap) {
				t.Errorf("gaps = %q, want one containing %q", got.Gaps, tc.gap)
			}
		})
	}
}

func TestFindingsOrderAndVerdict(t *testing.T) {
	// Hop 6 adds ~90ms that persists, and the destination at 400ms is more
	// than twice the slowest hop before it.
	trace := path(10*ms, 10*ms, 10*ms, 10*ms, 10*ms, 100*ms, 100*ms, 100*ms, 0, 0, 400*ms)

	t.Run("hop before routing", func(t *testing.T) {
		got := Diagnose(uniform(5*ms, 15*ms, 15*ms), trace)
		if len(got.Findings) != 2 || got.Findings[0].Verdict != HopLatencyBound || got.Findings[1].Verdict != RoutingBound {
			t.Fatalf("findings = %+v, want hop then routing", got.Findings)
		}
		assertVerdict(t, got, HopLatencyBound)
	})

	t.Run("DNS before both", func(t *testing.T) {
		got := Diagnose(uniform(200*ms, 15*ms, 15*ms), trace)
		if len(got.Findings) != 3 || got.Findings[0].Verdict != DNSBound {
			t.Fatalf("findings = %+v, want DNS first of three", got.Findings)
		}
		assertVerdict(t, got, DNSBound)
	})
}

func TestMissingData(t *testing.T) {
	t.Run("nothing at all", func(t *testing.T) {
		got := Diagnose(nil, nil)
		assertVerdict(t, got, Inconclusive)
		if len(got.Gaps) != 2 {
			t.Errorf("gaps = %q, want one for DNS and one for the route", got.Gaps)
		}
	})

	t.Run("healthy DNS without a trace cannot rule out the route", func(t *testing.T) {
		got := Diagnose(uniform(5*ms, 15*ms, 15*ms), nil)
		assertVerdict(t, got, Inconclusive)
	})

	t.Run("a finding stands even when the other check is missing", func(t *testing.T) {
		got := Diagnose(uniform(200*ms, 15*ms, 15*ms), nil)
		assertVerdict(t, got, DNSBound)
		if !hasGap(got, "no traceroute was run") {
			t.Errorf("gaps = %q, want the missing trace reported", got.Gaps)
		}
	})
}

func TestVerdictString(t *testing.T) {
	want := map[Verdict]string{
		Inconclusive: "inconclusive", Healthy: "healthy", DNSBound: "DNS-bound",
		HopLatencyBound: "hop-latency-bound", RoutingBound: "routing-bound",
	}
	for v, s := range want {
		if v.String() != s {
			t.Errorf("%d.String() = %q, want %q", v, v.String(), s)
		}
	}
	var zero Verdict
	if zero != Inconclusive {
		t.Error("the zero Verdict should be Inconclusive")
	}
}

func unmeasured(resolver string) dns.Result {
	return dns.Result{Resolver: resolver, Unmeasured: true}
}

// partial gives the first n hostnames the given results and leaves the rest
// unmeasured for every resolver in the list.
func partial(n int, resolvers []string, measured func(i int, resolver string) dns.Result) []HostLookup {
	return bench(func(i int) []dns.Result {
		var r []dns.Result
		for _, resolver := range resolvers {
			if i < n {
				r = append(r, measured(i, resolver))
			} else {
				r = append(r, unmeasured(resolver))
			}
		}
		return r
	})
}

func TestUnmeasuredDNS(t *testing.T) {
	both := []string{dns.ConfiguredResolver, dns.Cloudflare}
	timing := func(configured, public time.Duration) func(int, string) dns.Result {
		return func(_ int, resolver string) dns.Result {
			if resolver == dns.ConfiguredResolver {
				return res(resolver, configured)
			}
			return res(resolver, public)
		}
	}

	cases := []struct {
		name    string
		lookups []HostLookup
		want    Verdict
		summary string
		gap     string
	}{
		{
			name:    "measured half, all slow: judged on the half that was measured",
			lookups: partial(4, both, timing(200*ms, 15*ms)),
			want:    DNSBound,
			summary: "for 4 of 4 benchmark hostnames",
		},
		{
			name:    "the finding says how many were not measured",
			lookups: partial(4, both, timing(200*ms, 15*ms)),
			want:    DNSBound,
			summary: "4 more hostnames were not measured",
		},
		{
			name:    "over half unmeasured and slow: not enough to call it",
			lookups: partial(3, both, timing(200*ms, 15*ms)),
			want:    Inconclusive,
			gap:     "only 3 of 8 hostnames were measured",
		},
		{
			name:    "over half unmeasured and fast: not enough to call it healthy",
			lookups: partial(3, both, timing(5*ms, 15*ms)),
			want:    Inconclusive,
			gap:     "only 3 of 8 hostnames were measured",
		},
		{
			name:    "measured and fine, the rest unmeasured: healthy",
			lookups: partial(5, both, timing(5*ms, 15*ms)),
			want:    Healthy,
		},
		{
			name: "unmeasured is not a failure",
			// 1 of 4 measured is slow. If the 4 unmeasured counted as slow,
			// 5 of 8 would be, and this would read as DNS-bound.
			lookups: partial(4, both, func(i int, resolver string) dns.Result {
				if resolver == dns.ConfiguredResolver && i == 0 {
					return res(resolver, 200*ms)
				}
				return res(resolver, 5*ms)
			}),
			want: Healthy,
		},
		{
			name:    "the configured server measured too little to judge",
			lookups: partial(2, both, timing(200*ms, 15*ms))[:3],
			want:    Inconclusive,
			gap:     "only 2 of 3 hostnames were measured",
		},
		{
			name: "public resolvers mostly unmeasured: no comparison",
			lookups: bench(func(i int) []dns.Result {
				pub := unmeasured(dns.Cloudflare)
				if i < 2 {
					pub = res(dns.Cloudflare, 15*ms)
				}
				return []dns.Result{res(dns.ConfiguredResolver, 200*ms), pub}
			}),
			want: Inconclusive,
			gap:  "not measured enough to compare",
		},
		{
			name: "a public resolver measured on most hostnames is still a comparison",
			lookups: bench(func(i int) []dns.Result {
				pub := res(dns.Cloudflare, 15*ms)
				if i < 3 {
					pub = unmeasured(dns.Cloudflare)
				}
				return []dns.Result{res(dns.ConfiguredResolver, 200*ms), pub}
			}),
			want:    DNSBound,
			summary: "Cloudflare (1.1.1.1) did so for only 0 of 5",
		},
		{
			name: "public resolvers unmeasured do not matter if the configured one is fine",
			lookups: bench(func(int) []dns.Result {
				return []dns.Result{res(dns.ConfiguredResolver, 5*ms), unmeasured(dns.Cloudflare), unmeasured(dns.Google)}
			}),
			want: Healthy,
		},
		{
			name: "a failure measured before the time ran out still counts",
			lookups: bench(func(i int) []dns.Result {
				if i < 5 {
					return []dns.Result{failed(dns.ConfiguredResolver), res(dns.Cloudflare, 15*ms)}
				}
				return []dns.Result{unmeasured(dns.ConfiguredResolver), res(dns.Cloudflare, 15*ms)}
			}),
			want:    DNSBound,
			summary: "for 5 of 5",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Diagnose(tc.lookups, healthyTrace)
			assertVerdict(t, got, tc.want)
			if tc.summary != "" && (len(got.Findings) == 0 || !strings.Contains(got.Findings[0].Summary, tc.summary)) {
				t.Errorf("findings = %+v, want a summary containing %q", got.Findings, tc.summary)
			}
			if tc.gap != "" && !hasGap(got, tc.gap) {
				t.Errorf("gaps = %q, want one containing %q", got.Gaps, tc.gap)
			}
		})
	}
}
