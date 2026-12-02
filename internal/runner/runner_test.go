package runner

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vaibhav-M11/whyslow/internal/diagnostic"
	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/traceroute"
)

var testIP = net.IPv4(203, 0, 113, 7)

// fake returns a Runner whose measurements are instant and healthy.
func fake() *Runner {
	return &Runner{
		Lookup: func(_ context.Context, _ string, resolvers []string, _ dns.Options) []dns.Result {
			var results []dns.Result
			for _, resolver := range resolvers {
				results = append(results, dns.Result{Resolver: resolver, Duration: 10 * time.Millisecond})
			}
			return results
		},
		CanTraceroute: func() bool { return true },
		ResolveTarget: func(context.Context, string) (net.IP, error) { return testIP, nil },
		Trace: func(_ context.Context, _ string, opts traceroute.Options) (traceroute.Result, error) {
			hops := []traceroute.Hop{
				{TTL: 1, Address: "198.51.100.1", RTT: 3 * time.Millisecond},
				{TTL: 2, Address: testIP.String(), RTT: 5 * time.Millisecond, Final: true},
			}
			if opts.OnHop != nil {
				for _, hop := range hops {
					opts.OnHop(hop)
				}
			}
			return traceroute.Result{Stop: traceroute.StopDestination, Hops: hops}, nil
		},
	}
}

func TestRunHealthy(t *testing.T) {
	r := fake()

	report, err := r.Run(context.Background(), "example.test", nil)
	if err != nil {
		t.Fatal(err)
	}

	if report.Target != "example.test" || !report.TargetIP.Equal(testIP) {
		t.Errorf("target = %q (%v), want example.test (%v)", report.Target, report.TargetIP, testIP)
	}
	if len(report.Lookups) != len(dns.BenchmarkHosts) {
		t.Errorf("%d hostnames looked up, want %d", len(report.Lookups), len(dns.BenchmarkHosts))
	}
	for _, l := range report.Lookups {
		if len(l.Results) != len(Resolvers) {
			t.Errorf("%s: %d results, want %d", l.Host, len(l.Results), len(Resolvers))
		}
	}
	if report.Diagnosis.Verdict != diagnostic.Healthy {
		t.Errorf("verdict = %v, want healthy (gaps %q)", report.Diagnosis.Verdict, report.Diagnosis.Gaps)
	}
	if report.TraceNote != "" {
		t.Errorf("TraceNote = %q, want none", report.TraceNote)
	}
}

func TestDNSAndTraceRunAtTheSameTime(t *testing.T) {
	r := fake()
	dnsStarted, traceStarted := make(chan struct{}), make(chan struct{})
	lookup := r.Lookup
	var dnsOnce sync.Once
	r.Lookup = func(ctx context.Context, host string, resolvers []string, opts dns.Options) []dns.Result {
		dnsOnce.Do(func() { close(dnsStarted) })
		<-traceStarted
		return lookup(ctx, host, resolvers, opts)
	}
	trace := r.Trace
	r.Trace = func(ctx context.Context, host string, opts traceroute.Options) (traceroute.Result, error) {
		close(traceStarted)
		<-dnsStarted
		return trace(ctx, host, opts)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(context.Background(), "example.test", nil)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not finish: each measurement waits for the other to start, so they are running one after the other")
	}
}

func TestTraceSkippedWithoutPrivilege(t *testing.T) {
	r := fake()
	r.CanTraceroute = func() bool { return false }
	r.Trace = func(context.Context, string, traceroute.Options) (traceroute.Result, error) {
		t.Error("Trace called although CanTraceroute is false")
		return traceroute.Result{}, nil
	}

	report, err := r.Run(context.Background(), "example.test", nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"Traceroute skipped", "root", "CAP_NET_RAW", "DNS only"} {
		if !strings.Contains(report.TraceNote, want) {
			t.Errorf("TraceNote = %q, want it to mention %q", report.TraceNote, want)
		}
	}
	if len(report.Hops) != 0 {
		t.Errorf("got %d hops, want none", len(report.Hops))
	}
	if report.Diagnosis.Verdict != diagnostic.Inconclusive {
		t.Errorf("verdict = %v, want inconclusive: healthy DNS cannot rule out the route", report.Diagnosis.Verdict)
	}
}

func TestUnresolvableTargetSkipsTraceButKeepsDNS(t *testing.T) {
	r := fake()
	r.ResolveTarget = func(context.Context, string) (net.IP, error) { return nil, errors.New("no such host") }

	report, err := r.Run(context.Background(), "nope.invalid", nil)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(report.TraceNote, `"nope.invalid"`) || !strings.Contains(report.TraceNote, "no such host") {
		t.Errorf("TraceNote = %q, want the target and the cause", report.TraceNote)
	}
	if len(report.Lookups) != len(dns.BenchmarkHosts) {
		t.Error("DNS results are missing")
	}
}

func TestTraceFailureKeepsPartialHops(t *testing.T) {
	r := fake()
	r.Trace = func(context.Context, string, traceroute.Options) (traceroute.Result, error) {
		return traceroute.Result{Hops: []traceroute.Hop{{TTL: 1, Address: "198.51.100.1", RTT: time.Millisecond}}}, errors.New("socket closed")
	}

	report, err := r.Run(context.Background(), "example.test", nil)
	if err != nil {
		t.Fatal(err)
	}

	if len(report.Hops) != 1 || !strings.Contains(report.TraceNote, "stopped early: socket closed") {
		t.Errorf("hops = %v, note = %q", report.Hops, report.TraceNote)
	}
}

func TestCancelledRunReturnsTheContextError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := fake().Run(ctx, "example.test", nil)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

func TestResolveIPv4(t *testing.T) {
	ip, err := resolveIPv4(context.Background(), "192.0.2.5")
	if err != nil || !ip.Equal(net.IPv4(192, 0, 2, 5)) {
		t.Errorf("resolveIPv4(literal) = %v, %v", ip, err)
	}
	if _, err := resolveIPv4(context.Background(), "2001:db8::1"); err == nil {
		t.Error("an IPv6-only target resolved, but the trace is IPv4-only")
	}
}

func TestTraceEndingEarlyIsExplained(t *testing.T) {
	cases := []struct {
		stop traceroute.StopReason
		want []string
	}{
		{traceroute.StopSilence, []string{"stopped after 8 hops in a row without an answer", "filter ICMP"}},
		{traceroute.StopBudget, []string{"30s time limit"}},
		{traceroute.StopMaxHops, []string{"30-hop limit"}},
		{traceroute.StopUnreachable, []string{"unreachable"}},
		{traceroute.StopDestination, nil},
	}
	for _, tc := range cases {
		t.Run(tc.stop.String(), func(t *testing.T) {
			r := fake()
			r.Trace = func(context.Context, string, traceroute.Options) (traceroute.Result, error) {
				return traceroute.Result{Stop: tc.stop, Hops: []traceroute.Hop{{TTL: 1, Address: "198.51.100.1", RTT: time.Millisecond}}}, nil
			}

			report, err := r.Run(context.Background(), "example.test", nil)
			if err != nil {
				t.Fatal(err)
			}

			if report.TraceStop != tc.stop {
				t.Errorf("TraceStop = %v, want %v", report.TraceStop, tc.stop)
			}
			if tc.want == nil && report.TraceNote != "" {
				t.Errorf("TraceNote = %q, want none when the destination answered", report.TraceNote)
			}
			for _, want := range tc.want {
				if !strings.Contains(report.TraceNote, want) {
					t.Errorf("TraceNote = %q, want it to mention %q", report.TraceNote, want)
				}
			}
		})
	}
}

func TestRunnerUsesTheDefaultLimitsItQuotes(t *testing.T) {
	r := fake()
	var got traceroute.Options
	r.Trace = func(_ context.Context, _ string, opts traceroute.Options) (traceroute.Result, error) {
		got = opts
		return traceroute.Result{}, nil
	}
	if _, err := r.Run(context.Background(), "example.test", nil); err != nil {
		t.Fatal(err)
	}
	limits := []int{got.MaxHops, got.Probes, got.MaxSilentHops, int(got.Timeout), int(got.Budget)}
	if slices.ContainsFunc(limits, func(v int) bool { return v != 0 }) {
		t.Errorf("Run passed %+v, want zero limits so that the quoted defaults apply", got)
	}
}

func TestHostnamesAreMeasuredSideBySide(t *testing.T) {
	r := fake()
	lookup := r.Lookup
	var started sync.WaitGroup
	started.Add(len(dns.BenchmarkHosts))
	allStarted := make(chan struct{})
	go func() { started.Wait(); close(allStarted) }()
	r.Lookup = func(ctx context.Context, host string, resolvers []string, opts dns.Options) []dns.Result {
		// Each hostname makes one call per resolver; wait on its first.
		if resolvers[0] == Resolvers[0] {
			started.Done()
			select {
			case <-allStarted:
			case <-time.After(5 * time.Second):
				t.Error("a lookup waited for the others to start in vain: the hostnames are not being measured side by side")
			}
		}
		return lookup(ctx, host, resolvers, opts)
	}

	if _, err := r.Run(context.Background(), "example.test", nil); err != nil {
		t.Fatal(err)
	}
}

// stalledAfter returns a Lookup that answers the first n hostnames at once
// and gives no answer for the rest until its context ends, as a dead resolver
// would, after which it reports them Unmeasured like dns.Lookup does.
func stalledAfter(n int) func(context.Context, string, []string, dns.Options) []dns.Result {
	return func(ctx context.Context, host string, resolvers []string, _ dns.Options) []dns.Result {
		answer := dns.Result{Duration: 10 * time.Millisecond}
		if slices.Index(dns.BenchmarkHosts, host) >= n {
			<-ctx.Done()
			answer = dns.Result{Unmeasured: true}
		}
		var results []dns.Result
		for _, resolver := range resolvers {
			r := answer
			r.Resolver = resolver
			results = append(results, r)
		}
		return results
	}
}

func TestDNSBudgetLeavesTheRestUnmeasured(t *testing.T) {
	r := fake()
	r.DNSBudget = 100 * time.Millisecond
	r.Lookup = stalledAfter(3)

	start := time.Now()
	report, err := r.Run(context.Background(), "example.test", nil)
	if err != nil {
		t.Fatal(err)
	}

	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %v, want about the 100ms budget", took)
	}
	if len(report.Lookups) != len(dns.BenchmarkHosts) {
		t.Fatalf("%d hostnames in the report, want all %d: unmeasured ones must not be dropped", len(report.Lookups), len(dns.BenchmarkHosts))
	}
	unmeasured := 0
	for _, l := range report.Lookups {
		if len(l.Results) != len(Resolvers) {
			t.Errorf("%s has %d results, want %d", l.Host, len(l.Results), len(Resolvers))
		}
		for _, result := range l.Results {
			if result.Unmeasured {
				unmeasured++
			}
			if result.Err != nil {
				t.Errorf("%s through %s: Err = %v, want unmeasured results to carry no error", l.Host, result.Resolver, result.Err)
			}
		}
	}
	if want := (len(dns.BenchmarkHosts) - 3) * len(Resolvers); unmeasured != want {
		t.Errorf("%d unmeasured results, want %d", unmeasured, want)
	}

	for _, want := range []string{"100ms time limit", "15 of 24 lookups were not measured"} {
		if !strings.Contains(report.DNSNote, want) {
			t.Errorf("DNSNote = %q, want it to mention %q", report.DNSNote, want)
		}
	}
	if report.Diagnosis.Verdict != diagnostic.Inconclusive {
		t.Errorf("verdict = %v, want inconclusive: only 3 of 8 hostnames were measured", report.Diagnosis.Verdict)
	}
}

func TestNoDNSNoteWhenEverythingWasMeasured(t *testing.T) {
	report, err := fake().Run(context.Background(), "example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.DNSNote != "" {
		t.Errorf("DNSNote = %q, want none", report.DNSNote)
	}
}

func TestCancellingIsNotABudgetStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := fake()
	r.Lookup = func(ctx context.Context, _ string, resolvers []string, _ dns.Options) []dns.Result {
		cancel()
		<-ctx.Done()
		return []dns.Result{{Resolver: resolvers[0], Unmeasured: true}}
	}

	report, err := r.Run(ctx, "example.test", nil)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if report.DNSNote != "" {
		t.Errorf("DNSNote = %q, want none for a cancelled run", report.DNSNote)
	}
}
