package runner

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"whyslow/internal/diagnostic"
	"whyslow/internal/dns"
	"whyslow/internal/traceroute"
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
		Trace: func(context.Context, string, traceroute.Options) ([]traceroute.Hop, error) {
			return []traceroute.Hop{
				{TTL: 1, Address: "198.51.100.1", RTT: 3 * time.Millisecond},
				{TTL: 2, Address: testIP.String(), RTT: 5 * time.Millisecond, Final: true},
			}, nil
		},
	}
}

func TestRunHealthy(t *testing.T) {
	r := fake()

	report, err := r.Run(context.Background(), "example.test")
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
	var dnsOnce bool
	r.Lookup = func(ctx context.Context, host string, resolvers []string, opts dns.Options) []dns.Result {
		if !dnsOnce {
			dnsOnce = true
			close(dnsStarted)
			<-traceStarted
		}
		return lookup(ctx, host, resolvers, opts)
	}
	trace := r.Trace
	r.Trace = func(ctx context.Context, host string, opts traceroute.Options) ([]traceroute.Hop, error) {
		close(traceStarted)
		<-dnsStarted
		return trace(ctx, host, opts)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(context.Background(), "example.test")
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
	r.Trace = func(context.Context, string, traceroute.Options) ([]traceroute.Hop, error) {
		t.Error("Trace called although CanTraceroute is false")
		return nil, nil
	}

	report, err := r.Run(context.Background(), "example.test")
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

	report, err := r.Run(context.Background(), "nope.invalid")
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
	r.Trace = func(context.Context, string, traceroute.Options) ([]traceroute.Hop, error) {
		return []traceroute.Hop{{TTL: 1, Address: "198.51.100.1", RTT: time.Millisecond}}, errors.New("socket closed")
	}

	report, err := r.Run(context.Background(), "example.test")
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

	_, err := fake().Run(ctx, "example.test")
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
