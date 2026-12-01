package traceroute

import (
	"context"
	"errors"
	"flag"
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
			hops, err := run(context.Background(), sequence(tc.probes...), Options{MaxHops: 1})
			if err != nil {
				t.Fatalf("run: %v", err)
			}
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

	hops, err := run(context.Background(), probe, Options{Probes: 4})
	if err != nil || len(hops) != 2 || calls != 8 {
		t.Errorf("got %d hops from %d probes, err %v; want 2 hops from 8", len(hops), calls, err)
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
		hops, err := run(context.Background(), silentProbe, Options{MaxHops: tc.maxHops})
		if err != nil || len(hops) != tc.want {
			t.Errorf("MaxHops %d: got %d hops, err %v; want %d", tc.maxHops, len(hops), err, tc.want)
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

	hops, err := run(ctx, probe, Options{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	assertHops(t, hops, []Hop{{TTL: 1, Address: NoReply}})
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

	hops, err := Trace(ctx, "8.8.8.8", Options{})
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
