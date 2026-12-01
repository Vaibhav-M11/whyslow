//go:build !windows

package traceroute

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

const protocolICMP = 1

type packetConn interface {
	SetTTL(ttl int) error
	SetReadDeadline(t time.Time) error
	WriteTo(b []byte, dst net.Addr) (int, error)
	ReadFrom(b []byte) (int, net.Addr, error)
	Close() error
}

type rawConn struct{ *icmp.PacketConn }

func (c rawConn) SetTTL(ttl int) error { return c.IPv4PacketConn().SetTTL(ttl) }

func listenRaw(address string) (packetConn, error) {
	c, err := icmp.ListenPacket("ip4:icmp", address)
	if err != nil {
		return nil, err
	}
	return rawConn{c}, nil
}

// Replaced in tests to simulate missing privileges.
var listen = listenRaw

func openConn(address string) (packetConn, error) {
	conn, err := listen(address)
	if errors.Is(err, os.ErrPermission) {
		return nil, fmt.Errorf("%w: %w", ErrNoPrivilege, err)
	}
	if err != nil {
		return nil, fmt.Errorf("open ICMP socket: %w", err)
	}
	return conn, nil
}

// CanTraceroute reports whether this process can open the raw ICMP socket a
// trace needs, which requires root or, on Linux, CAP_NET_RAW. It sends no
// packets, so it cannot detect a firewall that drops replies.
func CanTraceroute() bool {
	conn, err := openConn("0.0.0.0")
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func newProber(ctx context.Context, dst net.IP) (probeFunc, func(), error) {
	conn, err := openConn(localAddrFor(dst))
	if err != nil {
		return nil, nil, err
	}
	// Unblock a pending read as soon as the context is cancelled.
	stop := context.AfterFunc(ctx, func() { conn.SetReadDeadline(time.Now()) })
	closeProber := func() {
		stop()
		conn.Close()
	}
	return rawProber(conn, dst, rand.IntN(1<<16)), closeProber, nil
}

// localAddrFor returns the local address used to reach dst. "Dialing" UDP only
// consults the routing table; nothing is sent.
func localAddrFor(dst net.IP) string {
	c, err := net.Dial("udp4", net.JoinHostPort(dst.String(), "33434"))
	if err != nil {
		return "0.0.0.0"
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}

// rawProber sends the echo request for one TTL and waits for the matching
// reply.
func rawProber(conn packetConn, dst net.IP, id int) probeFunc {
	return func(ctx context.Context, ttl int, timeout time.Duration) (Hop, bool, error) {
		hop := Hop{TTL: ttl, Address: NoReply}

		// The TTL doubles as the sequence number, so late replies to earlier
		// probes are not mistaken for this one.
		request := icmp.Message{
			Type: ipv4.ICMPTypeEcho,
			Body: &icmp.Echo{ID: id, Seq: ttl, Data: []byte("whyslow")},
		}
		packet, err := request.Marshal(nil)
		if err != nil {
			return hop, false, fmt.Errorf("build probe: %w", err)
		}
		if err := conn.SetTTL(ttl); err != nil {
			return hop, false, fmt.Errorf("set TTL %d: %w", ttl, err)
		}

		start := time.Now()
		deadline := start.Add(timeout)
		cappedByContext := false
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline, cappedByContext = d, true
		}
		if err := conn.SetReadDeadline(deadline); err != nil {
			return hop, false, fmt.Errorf("set read deadline: %w", err)
		}
		// Checked after setting the deadline so a concurrent cancel is not lost.
		if err := ctx.Err(); err != nil {
			return hop, false, err
		}
		if _, err := conn.WriteTo(packet, &net.IPAddr{IP: dst}); err != nil {
			hop.Err = fmt.Errorf("%w: %w", ErrProbeFailed, err)
			return hop, false, nil
		}

		buf := make([]byte, 1500)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return hop, false, ctxErr
				}
				var netErr net.Error
				if !errors.As(err, &netErr) || !netErr.Timeout() {
					return hop, false, fmt.Errorf("read reply for TTL %d: %w", ttl, err)
				}
				if cappedByContext {
					return hop, false, context.DeadlineExceeded
				}
				return hop, false, nil
			}
			rtt := time.Since(start)

			kind := classify(buf[:n], dst, id, ttl)
			if kind == unrelated {
				continue
			}
			hop.Address = peer.String()
			hop.RTT = rtt
			if kind == unreachable {
				hop.Err = ErrUnreachable
			}
			hop.Final = kind == echoReply || (kind == unreachable && hop.Address == dst.String())
			return hop, kind != timeExceeded, nil
		}
	}
}

type replyKind int

const (
	unrelated replyKind = iota
	echoReply
	timeExceeded
	unreachable
)

// classify identifies msg as a reply to the probe (dst, id, seq). A raw
// socket sees all of the host's ICMP traffic, so most checks are filtering.
func classify(msg []byte, dst net.IP, id, seq int) replyKind {
	m, err := icmp.ParseMessage(protocolICMP, msg)
	if err != nil {
		return unrelated
	}
	switch body := m.Body.(type) {
	case *icmp.Echo:
		if m.Type == ipv4.ICMPTypeEchoReply && body.ID == id && body.Seq == seq {
			return echoReply
		}
	case *icmp.TimeExceeded:
		if quotesProbe(body.Data, dst, id, seq) {
			return timeExceeded
		}
	case *icmp.DstUnreach:
		if quotesProbe(body.Data, dst, id, seq) {
			return unreachable
		}
	}
	return unrelated
}

// quotesProbe reports whether data, the original datagram quoted in an ICMP
// error (IP header plus at least 8 bytes), is our probe.
func quotesProbe(data []byte, dst net.IP, id, seq int) bool {
	if len(data) < ipv4.HeaderLen || data[0]>>4 != ipv4.Version {
		return false
	}
	headerLen := int(data[0]&0x0f) * 4
	if headerLen < ipv4.HeaderLen || len(data) < headerLen+8 {
		return false
	}
	if data[9] != protocolICMP || !net.IP(data[16:20]).Equal(dst) {
		return false
	}
	echo := data[headerLen:]
	return echo[0] == byte(ipv4.ICMPTypeEcho) &&
		int(binary.BigEndian.Uint16(echo[4:6])) == id &&
		int(binary.BigEndian.Uint16(echo[6:8])) == seq
}
