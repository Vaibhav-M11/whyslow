package traceroute

import (
	"context"
	"errors"
	"flag"
	"slices"
	"testing"
	"time"
)

var live = flag.Bool("live", false, "run tests that trace a real internet route")

// assertHops compares hops, ignoring RTT and Probes and matching Err with
// errors.Is.
func assertHops(t *testing.T, got, want []Hop) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d hops %+v, want %d", len(got), got, len(want))
	}
	for i := range want {
		g, w := got[i], want[i]
		if w.Err == nil && g.Err != nil || w.Err != nil && !errors.Is(g.Err, w.Err) {
			t.Errorf("hop %d: Err = %v, want %v", i+1, g.Err, w.Err)
		}
		if g.TTL != w.TTL || g.Address != w.Address || g.Final != w.Final {
			t.Errorf("hop %d = %+v, want %+v", i+1, g, w)
		}
	}
}

func silentProbe(context.Context, int, time.Duration) (Probe, bool, error) {
	return Probe{Address: NoReply}, false, nil
}

// sequence returns the given probes in order; done follows Final.
func sequence(probes ...Probe) probeFunc {
	i := 0
	return func(context.Context, int, time.Duration) (Probe, bool, error) {
		p := probes[i]
		i++
		return p, p.Final, nil
	}
}

func TestRunSamplesEachHop(t *testing.T) {
	const ms = time.Millisecond
	silent := Probe{Address: NoReply}
	router := func(addr string, rtt time.Duration) Probe { return Probe{Address: addr, RTT: rtt} }
	dst := func(rtt time.Duration) Probe { return Probe{Address: "dst", RTT: rtt, Final: true} }
	failed := Probe{Address: NoReply, Err: ErrProbeFailed}

	cases := []struct {
		name   string
		probes []Probe // three for the single hop
		want   Hop
	}{
		{
			name:   "median ignores one slow probe",
			probes: []Probe{router("a", 900*ms), router("a", 10*ms), router("a", 12*ms)},
			want:   Hop{Address: "a", RTT: 12 * ms},
		},
		{
			name:   "silent probes are left out of the median",
			probes: []Probe{silent, router("a", 10*ms), router("a", 20*ms)},
			want:   Hop{Address: "a", RTT: 15 * ms},
		},
		{
			name:   "most frequent responder names the hop",
			probes: []Probe{router("a", 1*ms), router("b", 2*ms), router("b", 3*ms)},
			want:   Hop{Address: "b", RTT: 2 * ms},
		},
		{
			name:   "all silent",
			probes: []Probe{silent, silent, silent},
			want:   Hop{Address: NoReply},
		},
		{
			name:   "failure with no answer is reported",
			probes: []Probe{silent, failed, silent},
			want:   Hop{Address: NoReply, Err: ErrProbeFailed},
		},
		{
			name:   "failure alongside an answer is only in Probes",
			probes: []Probe{failed, router("a", 5*ms), silent},
			want:   Hop{Address: "a", RTT: 5 * ms},
		},
		{
			name:   "unreachable is reported",
			probes: []Probe{silent, {Address: "a", RTT: 5 * ms, Err: ErrUnreachable}, silent},
			want:   Hop{Address: "a", RTT: 5 * ms, Err: ErrUnreachable},
		},
		{
			name:   "destination replies outrank a router's",
			probes: []Probe{router("a", 1*ms), router("a", 1*ms), dst(30 * ms)},
			want:   Hop{Address: "dst", RTT: 30 * ms, Final: true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := run(context.Background(), sequence(tc.probes...), Options{MaxHops: 1})
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			hops := res.Hops
			tc.want.TTL = 1
			assertHops(t, hops, []Hop{tc.want})
			if hops[0].RTT != tc.want.RTT {
				t.Errorf("RTT = %v, want %v", hops[0].RTT, tc.want.RTT)
			}
			if len(hops[0].Probes) != DefaultProbes {
				t.Errorf("got %d probes, want %d", len(hops[0].Probes), DefaultProbes)
			}
		})
	}
}

func TestRunStopsAfterFinishingFinalHop(t *testing.T) {
	calls := 0
	probe := func(_ context.Context, ttl int, _ time.Duration) (Probe, bool, error) {
		calls++
		return Probe{Address: "dst", Final: ttl == 2}, ttl == 2, nil
	}

	res, err := run(context.Background(), probe, Options{Probes: 4})
	if err != nil || len(res.Hops) != 2 || calls != 8 {
		t.Errorf("got %d hops from %d probes, err %v; want 2 hops from 8", len(res.Hops), calls, err)
	}
	if res.Stop != StopDestination {
		t.Errorf("Stop = %v, want %v", res.Stop, StopDestination)
	}
}

func TestRunHopLimit(t *testing.T) {
	cases := []struct {
		maxHops, want int
	}{
		{maxHops: 0, want: DefaultMaxHops},
		{maxHops: 2, want: 2},
		{maxHops: 1000, want: maxTTL},
	}
	for _, tc := range cases {
		res, err := run(context.Background(), silentProbe, Options{MaxHops: tc.maxHops, MaxSilentHops: 1000})
		if err != nil || len(res.Hops) != tc.want || res.Stop != StopMaxHops {
			t.Errorf("MaxHops %d: got %d hops, stop %v, err %v; want %d hops, stop %v",
				tc.maxHops, len(res.Hops), res.Stop, err, tc.want, StopMaxHops)
		}
	}
}

func TestRunCancelledReturnsPartialHops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	probe := func(ctx context.Context, ttl int, timeout time.Duration) (Probe, bool, error) {
		if ttl == 2 {
			cancel()
		}
		return silentProbe(ctx, ttl, timeout)
	}

	res, err := run(ctx, probe, Options{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	assertHops(t, res.Hops, []Hop{{TTL: 1, Address: NoReply}})
	if res.Stop != StopNone {
		t.Errorf("Stop = %v, want %v for a cancelled trace", res.Stop, StopNone)
	}
}

// answersThen returns a probe that is silent except at the listed TTLs, where
// the router answers, and at finalTTL, where the destination does (0 for never).
func answersThen(finalTTL int, answered ...int) probeFunc {
	return func(_ context.Context, ttl int, _ time.Duration) (Probe, bool, error) {
		if ttl == finalTTL {
			return Probe{Address: "dst", Final: true}, true, nil
		}
		if slices.Contains(answered, ttl) {
			return Probe{Address: "198.51.100.1"}, false, nil
		}
		return Probe{Address: NoReply}, false, nil
	}
}

func TestRunStopsAfterSilentHops(t *testing.T) {
	cases := []struct {
		name     string
		probe    probeFunc
		opts     Options
		wantHops int
		wantStop StopReason
	}{
		{
			name:     "never answers, default limit",
			probe:    silentProbe,
			wantHops: DefaultMaxSilentHops,
			wantStop: StopSilence,
		},
		{
			name:     "never answers, chosen limit",
			probe:    silentProbe,
			opts:     Options{MaxSilentHops: 3},
			wantHops: 3,
			wantStop: StopSilence,
		},
		{
			name:     "answers then goes quiet",
			probe:    answersThen(0, 1, 2, 3),
			opts:     Options{MaxSilentHops: 4},
			wantHops: 3 + 4,
			wantStop: StopSilence,
		},
		{
			name:     "an answer resets the count",
			probe:    answersThen(20, 4, 8, 12, 16),
			opts:     Options{MaxSilentHops: 4},
			wantHops: 20,
			wantStop: StopDestination,
		},
		{
			name:     "one short of the limit is not enough",
			probe:    answersThen(7, 1),
			opts:     Options{MaxSilentHops: 6},
			wantHops: 7,
			wantStop: StopDestination,
		},
		{
			name:     "the limit is reached just before the destination",
			probe:    answersThen(8, 1),
			opts:     Options{MaxSilentHops: 6},
			wantHops: 7,
			wantStop: StopSilence,
		},
		{
			name: "hops whose probes all failed count as silent",
			probe: func(context.Context, int, time.Duration) (Probe, bool, error) {
				return Probe{Address: NoReply, Err: ErrProbeFailed}, false, nil
			},
			opts:     Options{MaxSilentHops: 2},
			wantHops: 2,
			wantStop: StopSilence,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := run(context.Background(), tc.probe, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Hops) != tc.wantHops || res.Stop != tc.wantStop {
				t.Errorf("got %d hops, stop %v; want %d hops, stop %v", len(res.Hops), res.Stop, tc.wantHops, tc.wantStop)
			}
		})
	}
}

func TestRunBudget(t *testing.T) {
	// Hops 1 and 2 answer at once; every probe after that blocks until its
	// context ends, as a probe waiting for a reply that never comes would.
	probe := func(ctx context.Context, ttl int, timeout time.Duration) (Probe, bool, error) {
		if ttl <= 2 {
			return Probe{Address: "198.51.100.1"}, false, nil
		}
		<-ctx.Done()
		return Probe{}, false, ctx.Err()
	}

	start := time.Now()
	res, err := run(context.Background(), probe, Options{Budget: 100 * time.Millisecond, Timeout: time.Minute})
	took := time.Since(start)

	if err != nil {
		t.Fatalf("err = %v, want none: running out of budget is not an error", err)
	}
	if res.Stop != StopBudget {
		t.Errorf("Stop = %v, want %v", res.Stop, StopBudget)
	}
	if len(res.Hops) != 2 {
		t.Errorf("got %d hops, want the 2 completed ones", len(res.Hops))
	}
	if took > 2*time.Second {
		t.Errorf("took %v, want about the 100ms budget", took)
	}
}

func TestRunBudgetBeatsPerProbeTimeouts(t *testing.T) {
	// Silent probes that each take their full timeout: 3 probes of 40ms per
	// hop, with plenty of hops, would last far longer than the 150ms budget.
	probe := func(ctx context.Context, ttl int, timeout time.Duration) (Probe, bool, error) {
		select {
		case <-time.After(timeout):
			return Probe{Address: NoReply}, false, nil
		case <-ctx.Done():
			return Probe{}, false, ctx.Err()
		}
	}

	start := time.Now()
	res, err := run(context.Background(), probe, Options{Budget: 150 * time.Millisecond, Timeout: 40 * time.Millisecond, MaxSilentHops: 1000})

	if err != nil || res.Stop != StopBudget {
		t.Fatalf("stop = %v, err = %v; want %v", res.Stop, err, StopBudget)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %v, want about 150ms", took)
	}
}

func TestRunCancelledIsNotABudgetStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	probe := func(ctx context.Context, _ int, _ time.Duration) (Probe, bool, error) {
		cancel()
		<-ctx.Done()
		return Probe{}, false, ctx.Err()
	}

	res, err := run(ctx, probe, Options{})
	if !errors.Is(err, context.Canceled) || res.Stop != StopNone {
		t.Errorf("stop = %v, err = %v; want an error and no stop reason", res.Stop, err)
	}
}

func TestRunReportsUnreachable(t *testing.T) {
	probe := func(context.Context, int, time.Duration) (Probe, bool, error) {
		return Probe{Address: "198.51.100.1", Err: ErrUnreachable}, true, nil
	}

	res, err := run(context.Background(), probe, Options{})
	if err != nil || res.Stop != StopUnreachable || len(res.Hops) != 1 {
		t.Errorf("got %d hops, stop %v, err %v; want 1 hop, stop %v", len(res.Hops), res.Stop, err, StopUnreachable)
	}
}

func TestStopReasonStrings(t *testing.T) {
	seen := make(map[string]StopReason)
	for _, s := range []StopReason{StopNone, StopDestination, StopUnreachable, StopMaxHops, StopSilence, StopBudget} {
		if s.String() == "" {
			t.Errorf("%d has no description", s)
		}
		if other, dup := seen[s.String()]; dup {
			t.Errorf("%d and %d share the description %q", s, other, s.String())
		}
		seen[s.String()] = s
	}
}

// Manual check of the real probe path, which depends on the network allowing
// ICMP (many CI runners do not). On Linux and macOS it also needs privileges.
//
//	go test ./internal/traceroute -run Live -v -count=1 -live
func TestTraceLive(t *testing.T) {
	if !*live {
		t.Skip("pass -live to trace a real route")
	}
	if !CanTraceroute() {
		t.Skip("requires elevated privileges")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Second)
	defer cancel()

	res, err := Trace(ctx, "8.8.8.8", Options{})
	hops := res.Hops
	t.Logf("stopped: %v", res.Stop)
	for _, h := range hops {
		var samples []string
		for _, p := range h.Probes {
			if p.Address == NoReply {
				samples = append(samples, NoReply)
			} else {
				samples = append(samples, p.RTT.String())
			}
		}
		t.Logf("%2d  %-15s  median %v  %v  final=%t  err=%v", h.TTL, h.Address, h.RTT, samples, h.Final, h.Err)
	}
	if err != nil {
		t.Fatalf("Trace: %v", err)
	}
	if len(hops) == 0 || !hops[len(hops)-1].Final {
		t.Fatal("destination was not reached")
	}

	intermediate := hops[:len(hops)-1]
	answered := 0
	for _, h := range intermediate {
		if h.Address != NoReply {
			answered++
		}
	}
	if len(intermediate) > 0 && answered == 0 {
		t.Error("no intermediate hop answered; ICMP time exceeded replies are not arriving")
	}
}

func TestRunReportsEachHopAsItCompletes(t *testing.T) {
	var reported []Hop
	var probesAtReport []int
	probes := 0
	probe := func(_ context.Context, ttl int, _ time.Duration) (Probe, bool, error) {
		probes++
		return Probe{Address: "198.51.100.1", Final: ttl == 3}, ttl == 3, nil
	}

	res, err := run(context.Background(), probe, Options{Probes: 2, OnHop: func(h Hop) {
		reported = append(reported, h)
		probesAtReport = append(probesAtReport, probes)
	}})
	if err != nil {
		t.Fatal(err)
	}

	assertHops(t, reported, res.Hops)
	// Each hop arrives right after its own probes, not at the end.
	if !slices.Equal(probesAtReport, []int{2, 4, 6}) {
		t.Errorf("probes sent when each hop was reported = %v, want [2 4 6]", probesAtReport)
	}
}

func TestRunDoesNotReportTheHopCutOffByTheBudget(t *testing.T) {
	var reported []Hop
	probe := func(ctx context.Context, ttl int, _ time.Duration) (Probe, bool, error) {
		if ttl == 1 {
			return Probe{Address: "198.51.100.1"}, false, nil
		}
		<-ctx.Done()
		return Probe{}, false, ctx.Err()
	}

	res, err := run(context.Background(), probe, Options{Budget: 50 * time.Millisecond, OnHop: func(h Hop) {
		reported = append(reported, h)
	}})
	if err != nil || res.Stop != StopBudget {
		t.Fatalf("stop = %v, err = %v; want %v", res.Stop, err, StopBudget)
	}
	if len(reported) != 1 {
		t.Errorf("%d hops reported, want only the completed one", len(reported))
	}
}

// A probe's read deadline is capped at the context's, and the socket can time
// out a moment before the context notices its own deadline has passed.
func timesOutJustBeforeDeadline(ctx context.Context, _ int, _ time.Duration) (Probe, bool, error) {
	deadline, _ := ctx.Deadline()
	time.Sleep(time.Until(deadline) - 20*time.Millisecond)
	return Probe{}, false, context.DeadlineExceeded
}

func TestRunBudgetExpiryNoticedEarlyIsStillABudgetStop(t *testing.T) {
	res, err := run(context.Background(), timesOutJustBeforeDeadline, Options{Budget: 100 * time.Millisecond})

	if err != nil || res.Stop != StopBudget {
		t.Errorf("stop = %v, err = %v; want %v and no error", res.Stop, err, StopBudget)
	}
}

func TestRunCallerDeadlineNoticedEarlyIsNotABudgetStop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	res, err := run(ctx, timesOutJustBeforeDeadline, Options{Budget: time.Minute})

	if !errors.Is(err, context.DeadlineExceeded) || res.Stop != StopNone {
		t.Errorf("stop = %v, err = %v; want the caller's deadline as an error", res.Stop, err)
	}
}
