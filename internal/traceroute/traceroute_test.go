package traceroute

import (
	"context"
	"errors"
	"flag"
	"testing"
	"time"
)

var live = flag.Bool("live", false, "run tests that trace a real internet route")

// assertHops compares hops, ignoring RTT and matching Err with errors.Is.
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
		g.RTT, g.Err, w.RTT, w.Err = 0, nil, 0, nil
		if g != w {
			t.Errorf("hop %d = %+v, want %+v", i+1, g, w)
		}
	}
}

func silentProbe(_ context.Context, ttl int, _ time.Duration) (Hop, bool, error) {
	return Hop{TTL: ttl, Address: NoReply}, false, nil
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

	probe := func(ctx context.Context, ttl int, timeout time.Duration) (Hop, bool, error) {
		cancel()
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

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	hops, err := Trace(ctx, "8.8.8.8", Options{})
	for _, h := range hops {
		t.Logf("%2d  %-15s  %v  final=%t  err=%v", h.TTL, h.Address, h.RTT, h.Final, h.Err)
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
