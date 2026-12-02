//go:build !windows

package traceroute

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

var (
	testDst    = net.IPv4(203, 0, 113, 9).To4()
	testRouter = "198.51.100.1"
)

const testID = 4242

type packet struct {
	from string
	data []byte
}

// fakeConn plays back scripted replies for each TTL; once they are used up,
// reads time out.
type fakeConn struct {
	replies  map[int][]packet
	writeErr error
	ttl      int
	queue    []packet
	closed   bool
}

func (c *fakeConn) SetTTL(ttl int) error            { c.ttl = ttl; return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error { return nil }
func (c *fakeConn) Close() error                    { c.closed = true; return nil }

func (c *fakeConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	c.queue = c.replies[c.ttl]
	return len(b), c.writeErr
}

func (c *fakeConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if len(c.queue) == 0 {
		return 0, nil, os.ErrDeadlineExceeded
	}
	p := c.queue[0]
	c.queue = c.queue[1:]
	return copy(b, p.data), &net.IPAddr{IP: net.ParseIP(p.from)}, nil
}

func marshal(t *testing.T, typ icmp.Type, body icmp.MessageBody) []byte {
	t.Helper()
	b, err := (&icmp.Message{Type: typ, Body: body}).Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func reply(t *testing.T, from string, id, seq int) packet {
	return packet{from, marshal(t, ipv4.ICMPTypeEchoReply, &icmp.Echo{ID: id, Seq: seq})}
}

// quoted builds the original datagram that routers echo back in ICMP errors.
func quoted(t *testing.T, dst net.IP, id, seq int) []byte {
	header := make([]byte, ipv4.HeaderLen)
	header[0] = 0x45
	header[9] = protocolICMP
	copy(header[16:20], dst.To4())
	return append(header, marshal(t, ipv4.ICMPTypeEcho, &icmp.Echo{ID: id, Seq: seq})...)
}

func expired(t *testing.T, from string, dst net.IP, id, seq int) packet {
	return packet{from, marshal(t, ipv4.ICMPTypeTimeExceeded, &icmp.TimeExceeded{Data: quoted(t, dst, id, seq)})}
}

func unreach(t *testing.T, from string, seq int) packet {
	return packet{from, marshal(t, ipv4.ICMPTypeDestinationUnreachable, &icmp.DstUnreach{Data: quoted(t, testDst, testID, seq)})}
}

func TestRawProber(t *testing.T) {
	dst := testDst.String()
	otherDst := net.IPv4(192, 0, 2, 77)

	cases := []struct {
		name     string
		maxHops  int
		replies  map[int][]packet
		writeErr error
		want     []Hop
	}{
		{
			name: "router, silent hop, then destination",
			replies: map[int][]packet{
				1: {expired(t, testRouter, testDst, testID, 1)},
				3: {reply(t, dst, testID, 3)},
			},
			want: []Hop{
				{TTL: 1, Address: testRouter},
				{TTL: 2, Address: NoReply},
				{TTL: 3, Address: dst, Final: true},
			},
		},
		{
			name: "unrelated ICMP traffic is ignored",
			replies: map[int][]packet{
				1: {
					{testRouter, []byte{0xff}},
					{dst, marshal(t, ipv4.ICMPTypeEcho, &icmp.Echo{ID: testID, Seq: 1})},
					reply(t, dst, testID+1, 1),
					reply(t, dst, testID, 9),
					expired(t, testRouter, testDst, testID+1, 1),
					expired(t, testRouter, testDst, testID, 9),
					expired(t, testRouter, otherDst, testID, 1),
					{testRouter, marshal(t, ipv4.ICMPTypeTimeExceeded, &icmp.TimeExceeded{Data: []byte{0x45}})},
					reply(t, dst, testID, 1),
				},
			},
			want: []Hop{{TTL: 1, Address: dst, Final: true}},
		},
		{
			name:    "router reporting unreachable ends the trace",
			replies: map[int][]packet{1: {unreach(t, testRouter, 1)}},
			want:    []Hop{{TTL: 1, Address: testRouter, Err: ErrUnreachable}},
		},
		{
			name:    "destination reporting unreachable is final",
			replies: map[int][]packet{1: {unreach(t, dst, 1)}},
			want:    []Hop{{TTL: 1, Address: dst, Final: true, Err: ErrUnreachable}},
		},
		{
			name:     "send failure is distinct from silence",
			maxHops:  2,
			writeErr: syscall.ENOBUFS,
			want: []Hop{
				{TTL: 1, Address: NoReply, Err: ErrProbeFailed},
				{TTL: 2, Address: NoReply, Err: ErrProbeFailed},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := &fakeConn{replies: tc.replies, writeErr: tc.writeErr}
			res, err := run(context.Background(), rawProber(conn, testDst, testID), Options{MaxHops: tc.maxHops, Probes: 1})
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			assertHops(t, res.Hops, tc.want)
		})
	}
}

// With several probes per hop, each must only accept its own reply.
func TestRawProberIgnoresLateReplies(t *testing.T) {
	conn := &fakeConn{replies: map[int][]packet{
		// Every write replays this queue: the reply to the first probe.
		1: {reply(t, testDst.String(), testID, 1)},
	}}

	res, err := run(context.Background(), rawProber(conn, testDst, testID), Options{MaxHops: 1, Probes: 3})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for i, p := range res.Hops[0].Probes {
		if answered := p.Address != NoReply; answered != (i == 0) {
			t.Errorf("probe %d: answered = %t", i+1, answered)
		}
	}
}

func fakeListen(t *testing.T, conn packetConn, err error) {
	t.Helper()
	old := listen
	t.Cleanup(func() { listen = old })
	listen = func(string) (packetConn, error) { return conn, err }
}

func TestNoPrivilege(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EPERM, syscall.EACCES} {
		t.Run(errno.Error(), func(t *testing.T) {
			fakeListen(t, nil, &net.OpError{Op: "listen", Net: "ip4:icmp", Err: os.NewSyscallError("socket", errno)})

			if CanTraceroute() {
				t.Error("CanTraceroute() = true, want false")
			}
			if _, err := Trace(context.Background(), "127.0.0.1", Options{}); !errors.Is(err, ErrNoPrivilege) {
				t.Errorf("Trace err = %v, want ErrNoPrivilege", err)
			}
		})
	}
}

func TestCanTracerouteWithPrivilege(t *testing.T) {
	conn := &fakeConn{}
	fakeListen(t, conn, nil)

	if !CanTraceroute() {
		t.Error("CanTraceroute() = false, want true")
	}
	if !conn.closed {
		t.Error("CanTraceroute() left the socket open")
	}
}

// Checks the real, unfaked behavior of an unprivileged process.
func TestUnprivilegedProcess(t *testing.T) {
	if CanTraceroute() {
		t.Skip("process has raw socket privileges")
	}
	_, err := Trace(context.Background(), "127.0.0.1", Options{})
	if !errors.Is(err, ErrNoPrivilege) {
		t.Errorf("Trace err = %v, want ErrNoPrivilege", err)
	}
}
