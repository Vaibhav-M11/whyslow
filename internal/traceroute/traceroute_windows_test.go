package traceroute

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

var (
	testDst    = net.IPv4(203, 0, 113, 9).To4()
	testRouter = net.IPv4(198, 51, 100, 1)
)

type sendResult struct {
	reply echoReply
	err   error
}

func answer(addr net.IP, status uint32) sendResult {
	return sendResult{reply: echoReply{addr: addr, status: status, rtt: 7 * time.Millisecond}}
}

// noReply is what IcmpSendEcho yields when it returns zero replies.
func noReply(code uint32) sendResult {
	return sendResult{err: syscall.Errno(code)}
}

// scripted plays back one result per TTL; later TTLs time out. Tests using it
// send one probe per hop unless they say otherwise.
func scripted(results ...sendResult) sendFunc {
	return func(ttl int, _ time.Duration) (echoReply, error) {
		if ttl > len(results) {
			return echoReply{}, syscall.Errno(ipReqTimedOut)
		}
		return results[ttl-1].reply, results[ttl-1].err
	}
}

func TestAPIProber(t *testing.T) {
	router, dst := testRouter.String(), testDst.String()

	cases := []struct {
		name    string
		maxHops int
		results []sendResult
		want    []Hop
	}{
		{
			name: "router, silent hop, then destination",
			results: []sendResult{
				answer(testRouter, ipTTLExpiredTransit),
				noReply(ipReqTimedOut),
				answer(testDst, ipSuccess),
			},
			want: []Hop{
				{TTL: 1, Address: router},
				{TTL: 2, Address: NoReply},
				{TTL: 3, Address: dst, Final: true},
			},
		},
		{
			name: "failures are distinct from silence and do not end the trace",
			results: []sendResult{
				noReply(ipNoResources),
				noReply(uint32(windows.ERROR_NOT_ENOUGH_MEMORY)),
				noReply(ipReqTimedOut),
				{err: errors.New("not an errno")},
				answer(testRouter, 11014),
				answer(testDst, ipSuccess),
			},
			want: []Hop{
				{TTL: 1, Address: NoReply, Err: ErrProbeFailed},
				{TTL: 2, Address: NoReply, Err: ErrProbeFailed},
				{TTL: 3, Address: NoReply},
				{TTL: 4, Address: NoReply, Err: ErrProbeFailed},
				{TTL: 5, Address: router, Err: ErrProbeFailed},
				{TTL: 6, Address: dst, Final: true},
			},
		},
		{
			name:    "router reporting unreachable ends the trace",
			results: []sendResult{answer(testRouter, ipDestNetUnreachable)},
			want:    []Hop{{TTL: 1, Address: router, Err: ErrUnreachable}},
		},
		{
			name:    "destination reporting unreachable is final",
			results: []sendResult{answer(testDst, ipDestPortUnreachable)},
			want:    []Hop{{TTL: 1, Address: dst, Final: true, Err: ErrUnreachable}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probe := apiProber(scripted(tc.results...), testDst)
			res, err := run(context.Background(), probe, Options{MaxHops: tc.maxHops, Probes: 1})
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			assertHops(t, res.Hops, tc.want)
		})
	}
}

func TestAPIProberKeepsFailureCause(t *testing.T) {
	probe := apiProber(scripted(noReply(uint32(windows.ERROR_NOT_ENOUGH_MEMORY))), testDst)
	p, _, err := probe(context.Background(), 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(p.Err, windows.ERROR_NOT_ENOUGH_MEMORY) {
		t.Errorf("Err = %v, want it to wrap ERROR_NOT_ENOUGH_MEMORY", p.Err)
	}
}

func TestAPIProberContextDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	var sent time.Duration
	send := func(_ int, timeout time.Duration) (echoReply, error) {
		sent = timeout
		return echoReply{}, syscall.Errno(ipReqTimedOut)
	}

	_, _, err := apiProber(send, testDst)(ctx, 1, time.Minute)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
	if sent > time.Second {
		t.Errorf("timeout passed to send = %v, want at most the context's 1s", sent)
	}
}

func TestParseReply(t *testing.T) {
	buf := make([]byte, replyBufferSize)
	copy(buf, []byte{
		198, 51, 100, 1, // Address, network order
		0x05, 0x2b, 0, 0, // Status 11013
		9, 0, 0, 0, // RoundTripTime
	})

	got := parseReply(buf)
	if !got.addr.Equal(testRouter) || got.status != ipTTLExpiredTransit || got.rtt != 9*time.Millisecond {
		t.Errorf("parseReply = %+v", got)
	}
}

func TestStatusErrorText(t *testing.T) {
	if got := statusError(ipReqTimedOut).Error(); !strings.Contains(strings.ToLower(got), "timed out") {
		t.Errorf("11010 described as %q", got)
	}
}

// Calls the real ICMP API. Loopback needs neither a network nor elevation.
func TestTraceLoopback(t *testing.T) {
	if !CanTraceroute() {
		t.Fatal("CanTraceroute() = false, want true on Windows")
	}
	res, err := Trace(context.Background(), "127.0.0.1", Options{})
	if err != nil {
		t.Fatalf("Trace: %v", err)
	}
	assertHops(t, res.Hops, []Hop{{TTL: 1, Address: "127.0.0.1", Final: true}})
}
