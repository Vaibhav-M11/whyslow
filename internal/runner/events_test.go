package runner

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/traceroute"
)

// record runs r and returns every event in the order delivered. It appends
// without locking, which is safe only because calls must not overlap.
func record(t *testing.T, ctx context.Context, r *Runner) ([]Event, Report, error) {
	t.Helper()
	var events []Event
	report, err := r.Run(ctx, "example.test", func(e Event) { events = append(events, e) })
	return events, report, err
}

func only[T Event](events []Event) []T {
	var matched []T
	for _, e := range events {
		if m, ok := e.(T); ok {
			matched = append(matched, m)
		}
	}
	return matched
}

func positions[T Event](events []Event) []int {
	var at []int
	for i, e := range events {
		if _, ok := e.(T); ok {
			at = append(at, i)
		}
	}
	return at
}

// assertOneLookupPerPair checks the LookupDone events against the report.
func assertOneLookupPerPair(t *testing.T, events []Event, report Report) {
	t.Helper()
	type pair struct{ host, resolver string }
	seen := make(map[pair]dns.Result)
	for _, e := range only[LookupDone](events) {
		p := pair{e.Host, e.Result.Resolver}
		if _, dup := seen[p]; dup {
			t.Errorf("two LookupDone events for %v", p)
		}
		seen[p] = e.Result
	}
	if want := len(dns.BenchmarkHosts) * len(Resolvers); len(seen) != want {
		t.Errorf("%d pairs reported, want %d", len(seen), want)
	}
	for _, l := range report.Lookups {
		for _, result := range l.Results {
			got, ok := seen[pair{l.Host, result.Resolver}]
			if !ok || got.Duration != result.Duration || got.Unmeasured != result.Unmeasured {
				t.Errorf("%s through %q: event %+v does not match report %+v", l.Host, result.Resolver, got, result)
			}
		}
	}
}

func TestEventsMatchTheReport(t *testing.T) {
	events, report, err := record(t, context.Background(), fake())
	if err != nil {
		t.Fatal(err)
	}

	assertOneLookupPerPair(t, events, report)

	dnsDone, lookups := positions[DNSDone](events), positions[LookupDone](events)
	if len(dnsDone) != 1 || len(lookups) == 0 || dnsDone[0] < lookups[len(lookups)-1] {
		t.Errorf("DNSDone at %v, last LookupDone at %v: want one DNSDone after every lookup", dnsDone, lookups)
	}

	resolved, hops, done := positions[TargetResolved](events), positions[HopDone](events), positions[TraceDone](events)
	if len(resolved) != 1 || len(done) != 1 || len(hops) != len(report.Hops) {
		t.Fatalf("got %d TargetResolved, %d HopDone, %d TraceDone; want 1, %d, 1", len(resolved), len(hops), len(done), len(report.Hops))
	}
	if !(resolved[0] < hops[0] && hops[len(hops)-1] < done[0]) {
		t.Errorf("order: resolved %v, hops %v, done %v", resolved, hops, done)
	}
	for i, e := range only[HopDone](events) {
		if e.Hop.TTL != report.Hops[i].TTL || e.Hop.Address != report.Hops[i].Address {
			t.Errorf("hop event %d = %+v, want %+v", i, e.Hop, report.Hops[i])
		}
	}
	if ip := only[TargetResolved](events)[0].IP; !ip.Equal(report.TargetIP) {
		t.Errorf("TargetResolved = %v, report has %v", ip, report.TargetIP)
	}
}

func TestUnmeasuredPairsAreStillReported(t *testing.T) {
	r := fake()
	r.DNSBudget = 100 * time.Millisecond
	r.Lookup = stalledAfter(3)

	events, report, err := record(t, context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}

	assertOneLookupPerPair(t, events, report)
	unmeasured := 0
	for _, e := range only[LookupDone](events) {
		if e.Result.Unmeasured {
			unmeasured++
		}
	}
	if want := (len(dns.BenchmarkHosts) - 3) * len(Resolvers); unmeasured != want {
		t.Errorf("%d unmeasured events, want %d", unmeasured, want)
	}
	if done := only[DNSDone](events); len(done) != 1 || done[0].Note != report.DNSNote || done[0].Note == "" {
		t.Errorf("DNSDone = %+v, want the report's note %q", done, report.DNSNote)
	}
}

// Every way a trace can end must send exactly one TraceDone.
func TestTraceDoneIsSentOnEveryPath(t *testing.T) {
	partialHops := func(stop traceroute.StopReason, err error) func(context.Context, string, traceroute.Options) (traceroute.Result, error) {
		return func(_ context.Context, _ string, opts traceroute.Options) (traceroute.Result, error) {
			hop := traceroute.Hop{TTL: 1, Address: "198.51.100.1"}
			opts.OnHop(hop)
			return traceroute.Result{Hops: []traceroute.Hop{hop}, Stop: stop}, err
		}
	}

	cases := []struct {
		name     string
		setup    func(r *Runner, cancel context.CancelFunc)
		wantStop traceroute.StopReason
		wantNote string // substring; "" means the note must be empty
		wantErr  error
		wantHops int
	}{
		{
			name:     "destination answered",
			setup:    func(*Runner, context.CancelFunc) {},
			wantStop: traceroute.StopDestination,
			wantHops: 2,
		},
		{
			name:     "stopped by a limit",
			setup:    func(r *Runner, _ context.CancelFunc) { r.Trace = partialHops(traceroute.StopSilence, nil) },
			wantStop: traceroute.StopSilence,
			wantNote: "in a row without an answer",
			wantHops: 1,
		},
		{
			name:     "skipped without privilege",
			setup:    func(r *Runner, _ context.CancelFunc) { r.CanTraceroute = func() bool { return false } },
			wantStop: traceroute.StopNone,
			wantNote: "Traceroute skipped",
		},
		{
			name: "target does not resolve",
			setup: func(r *Runner, _ context.CancelFunc) {
				r.ResolveTarget = func(context.Context, string) (net.IP, error) { return nil, errors.New("no such host") }
			},
			wantStop: traceroute.StopNone,
			wantNote: "no such host",
		},
		{
			name: "hard trace error",
			setup: func(r *Runner, _ context.CancelFunc) {
				r.Trace = partialHops(traceroute.StopNone, errors.New("socket closed"))
			},
			wantStop: traceroute.StopNone,
			wantNote: "socket closed",
			wantHops: 1,
		},
		{
			name: "cancelled during the trace",
			setup: func(r *Runner, cancel context.CancelFunc) {
				r.Trace = func(ctx context.Context, _ string, _ traceroute.Options) (traceroute.Result, error) {
					cancel()
					return traceroute.Result{}, ctx.Err()
				}
			},
			wantStop: traceroute.StopNone,
			wantErr:  context.Canceled,
		},
		{
			name: "cancelled while resolving",
			setup: func(r *Runner, cancel context.CancelFunc) {
				r.ResolveTarget = func(ctx context.Context, _ string) (net.IP, error) {
					cancel()
					return nil, ctx.Err()
				}
			},
			wantStop: traceroute.StopNone,
			wantErr:  context.Canceled,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := fake()
			tc.setup(r, cancel)

			events, report, err := record(t, ctx, r)

			if !errors.Is(err, tc.wantErr) {
				t.Errorf("Run err = %v, want %v", err, tc.wantErr)
			}
			done := only[TraceDone](events)
			if len(done) != 1 {
				t.Fatalf("%d TraceDone events, want exactly 1", len(done))
			}
			if done[0].Stop != tc.wantStop || done[0].Stop != report.TraceStop || done[0].Note != report.TraceNote {
				t.Errorf("TraceDone = %+v; report has stop %v, note %q; want stop %v", done[0], report.TraceStop, report.TraceNote, tc.wantStop)
			}
			if tc.wantNote == "" && done[0].Note != "" {
				t.Errorf("Note = %q, want empty", done[0].Note)
			}
			if !strings.Contains(done[0].Note, tc.wantNote) {
				t.Errorf("Note = %q, want it to contain %q", done[0].Note, tc.wantNote)
			}
			hops, at := positions[HopDone](events), positions[TraceDone](events)[0]
			if len(hops) != tc.wantHops || (len(hops) > 0 && hops[len(hops)-1] > at) {
				t.Errorf("HopDone at %v with TraceDone at %d; want %d hops, all before it", hops, at, tc.wantHops)
			}
			if got := len(only[DNSDone](events)); got != 1 {
				t.Errorf("%d DNSDone events, want exactly 1", got)
			}
		})
	}
}

func TestCancelledRunHasNoDNSNote(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	events, _, err := record(t, ctx, fake())

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if done := only[DNSDone](events); len(done) != 1 || done[0].Note != "" {
		t.Errorf("DNSDone = %+v, want one with no note", done)
	}
}

func TestCallbackCallsNeverOverlap(t *testing.T) {
	var inside, overlaps, calls atomic.Int32
	_, err := fake().Run(context.Background(), "example.test", func(Event) {
		if inside.Add(1) > 1 {
			overlaps.Add(1)
		}
		calls.Add(1)
		time.Sleep(time.Millisecond) // widen the window for an overlap
		inside.Add(-1)
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() == 0 || overlaps.Load() != 0 {
		t.Errorf("%d calls, %d of them overlapping; want some calls and no overlap", calls.Load(), overlaps.Load())
	}
}

func TestNoCallbackAfterRunReturns(t *testing.T) {
	r := fake()
	r.DNSBudget = 50 * time.Millisecond
	r.Lookup = stalledAfter(2)

	var returned atomic.Bool
	var late atomic.Int32
	_, err := r.Run(context.Background(), "example.test", func(Event) {
		if returned.Load() {
			late.Add(1)
		}
	})
	returned.Store(true)
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(50 * time.Millisecond)
	if late.Load() != 0 {
		t.Errorf("%d calls after Run returned", late.Load())
	}
}

// waitFor fails the test, rather than hanging, if signal never closes.
func waitFor(t *testing.T, signal <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(5 * time.Second):
		t.Errorf("never received %s while the other measurement was still running", what)
	}
}

// The trace cannot finish until a DNS result has been delivered, so events
// must arrive while measuring, not in a batch at the end.
func TestDNSEventsArriveWhileTheTraceRuns(t *testing.T) {
	r := fake()
	gotLookup := make(chan struct{})
	trace := r.Trace
	r.Trace = func(ctx context.Context, host string, opts traceroute.Options) (traceroute.Result, error) {
		waitFor(t, gotLookup, "a LookupDone")
		return trace(ctx, host, opts)
	}

	var seen atomic.Bool
	if _, err := r.Run(context.Background(), "example.test", func(e Event) {
		if _, ok := e.(LookupDone); ok && !seen.Swap(true) {
			close(gotLookup)
		}
	}); err != nil {
		t.Fatal(err)
	}
}

// Likewise a hop must be delivered while DNS and the rest of the trace are
// still going.
func TestHopEventsArriveWhileMeasuring(t *testing.T) {
	r := fake()
	gotHop := make(chan struct{})
	lookup := r.Lookup
	r.Lookup = func(ctx context.Context, host string, resolvers []string, opts dns.Options) []dns.Result {
		waitFor(t, gotHop, "a HopDone")
		return lookup(ctx, host, resolvers, opts)
	}
	r.Trace = func(_ context.Context, _ string, opts traceroute.Options) (traceroute.Result, error) {
		opts.OnHop(traceroute.Hop{TTL: 1, Address: "198.51.100.1"})
		waitFor(t, gotHop, "the first hop, before the trace returned")
		return traceroute.Result{Stop: traceroute.StopDestination}, nil
	}

	var seen atomic.Bool
	if _, err := r.Run(context.Background(), "example.test", func(e Event) {
		if _, ok := e.(HopDone); ok && !seen.Swap(true) {
			close(gotHop)
		}
	}); err != nil {
		t.Fatal(err)
	}
}

func TestResultsWithinAHostnameArriveInResolverOrder(t *testing.T) {
	events, _, err := record(t, context.Background(), fake())
	if err != nil {
		t.Fatal(err)
	}
	order := make(map[string][]string)
	for _, e := range only[LookupDone](events) {
		order[e.Host] = append(order[e.Host], e.Result.Resolver)
	}
	for host, got := range order {
		if !slices.Equal(got, Resolvers) {
			t.Errorf("%s: resolvers arrived as %q, want %q", host, got, Resolvers)
		}
	}
}
