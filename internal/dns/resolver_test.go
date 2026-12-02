package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var fakeIP = net.IPv4(192, 0, 2, 10)

const fakeHost = "whyslow.test."

// fakeDNS is a local DNS server listening on the same UDP and TCP port.
type fakeDNS struct {
	addr string
	// drop reports whether to ignore the n-th UDP query, counting from 1.
	drop     func(n int64) bool
	truncate bool // answer over UDP with only the truncated flag

	udpQueries, tcpQueries atomic.Int64
}

func startFakeDNS(t *testing.T, server *fakeDNS) *fakeDNS {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		tcp.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close(); udp.Close() })
	server.addr = tcp.Addr().String()

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			count := server.udpQueries.Add(1)
			if server.drop != nil && server.drop(count) {
				continue
			}
			if reply := respond(buf[:n], server.truncate); reply != nil {
				udp.WriteTo(reply, from)
			}
		}
	}()

	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for {
					// TCP messages carry a two-byte length prefix.
					var length uint16
					if binary.Read(conn, binary.BigEndian, &length) != nil {
						return
					}
					query := make([]byte, length)
					if _, err := io.ReadFull(conn, query); err != nil {
						return
					}
					server.tcpQueries.Add(1)
					reply := respond(query, false)
					if reply == nil {
						return
					}
					conn.Write(binary.BigEndian.AppendUint16(nil, uint16(len(reply))))
					conn.Write(reply)
				}
			}()
		}
	}()
	return server
}

// respond answers A queries with fakeIP and other types with no records.
func respond(query []byte, truncated bool) []byte {
	var m dnsmessage.Message
	if m.Unpack(query) != nil || len(m.Questions) == 0 {
		return nil
	}
	q := m.Questions[0]
	m.Header = dnsmessage.Header{ID: m.ID, Response: true, Truncated: truncated, RecursionAvailable: true}
	m.Additionals = nil
	if !truncated && q.Type == dnsmessage.TypeA {
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte(fakeIP.To4())},
		}}
	}
	reply, err := m.Pack()
	if err != nil {
		return nil
	}
	return reply
}

func assertResolved(t *testing.T, r Result) {
	t.Helper()
	if r.Err != nil {
		t.Fatalf("Err = %v, want nil", r.Err)
	}
	if len(r.IPs) != 1 || !r.IPs[0].Equal(fakeIP) {
		t.Errorf("IPs = %v, want [%v]", r.IPs, fakeIP)
	}
}

func TestCustomResolverUsesUDP(t *testing.T) {
	server := startFakeDNS(t, &fakeDNS{})

	r := lookupOne(context.Background(), fakeHost, server.addr, Options{})

	assertResolved(t, r)
	if r.Resolver != server.addr {
		t.Errorf("Resolver = %q, want %q", r.Resolver, server.addr)
	}
	if len(r.Samples) != DefaultSamples {
		t.Errorf("got %d samples, want %d", len(r.Samples), DefaultSamples)
	}
	if udp, tcp := server.udpQueries.Load(), server.tcpQueries.Load(); udp == 0 || tcp != 0 {
		t.Errorf("queries: %d UDP, %d TCP; want UDP only", udp, tcp)
	}
}

func TestTruncatedAnswerFallsBackToTCP(t *testing.T) {
	server := startFakeDNS(t, &fakeDNS{truncate: true})

	r := lookupOne(context.Background(), fakeHost, server.addr, Options{Samples: 1})

	assertResolved(t, r)
	if udp, tcp := server.udpQueries.Load(), server.tcpQueries.Load(); udp == 0 || tcp == 0 {
		t.Errorf("queries: %d UDP, %d TCP; want both", udp, tcp)
	}
}

func TestDroppedQueriesTimeOut(t *testing.T) {
	server := startFakeDNS(t, &fakeDNS{drop: func(int64) bool { return true }})
	const timeout = 300 * time.Millisecond

	r := lookupOne(context.Background(), fakeHost, server.addr, Options{Samples: 2, Timeout: timeout})

	var dnsErr *net.DNSError
	if !errors.As(r.Err, &dnsErr) || !dnsErr.IsTimeout {
		t.Fatalf("Err = %v, want a DNS timeout", r.Err)
	}
	if r.Duration != 0 {
		t.Errorf("Duration = %v, want 0 when nothing succeeded", r.Duration)
	}
	if len(r.Samples) != 2 {
		t.Fatalf("got %d samples, want 2", len(r.Samples))
	}
	for i, s := range r.Samples {
		// Each sample gets its own timeout.
		if s.Duration < timeout/2 || s.Duration > timeout+time.Second {
			t.Errorf("sample %d took %v, want about %v", i, s.Duration, timeout)
		}
	}
}

func TestPartialFailureIsNotAnError(t *testing.T) {
	// The first sample sends an A and an AAAA query; drop both.
	server := startFakeDNS(t, &fakeDNS{drop: func(n int64) bool { return n <= 2 }})
	const timeout = 300 * time.Millisecond

	r := lookupOne(context.Background(), fakeHost, server.addr, Options{Timeout: timeout})

	assertResolved(t, r)
	if r.Samples[0].Err == nil {
		t.Error("first sample succeeded, want a failure")
	}
	if r.Duration >= timeout {
		t.Errorf("Duration = %v, want the failed sample excluded", r.Duration)
	}
}

func TestCancelledContextStopsSampling(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	r := lookupOne(ctx, fakeHost, Cloudflare, Options{})

	if !r.Unmeasured || r.Err != nil || len(r.Samples) != 0 {
		t.Errorf("got %+v, want unmeasured with no error and no samples", r)
	}
}

func TestContextEndingMidLookup(t *testing.T) {
	t.Run("a sample cut off by the context is not a failure", func(t *testing.T) {
		server := startFakeDNS(t, &fakeDNS{drop: func(int64) bool { return true }})
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()

		r := lookupOne(ctx, fakeHost, server.addr, Options{})

		if !r.Unmeasured || r.Err != nil || len(r.Samples) != 0 {
			t.Errorf("got %+v, want unmeasured: no sample finished before the context ended", r)
		}
	})

	t.Run("an earlier real timeout still counts as a failure", func(t *testing.T) {
		server := startFakeDNS(t, &fakeDNS{drop: func(int64) bool { return true }})
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()

		r := lookupOne(ctx, fakeHost, server.addr, Options{Timeout: 100 * time.Millisecond})

		if r.Unmeasured || r.Err == nil || len(r.Samples) != 2 {
			t.Errorf("got %+v, want a measured failure from the 2 samples that timed out on their own", r)
		}
	})

	t.Run("an earlier success is kept", func(t *testing.T) {
		// The first sample sends an A and an AAAA query and gets both answered.
		server := startFakeDNS(t, &fakeDNS{drop: func(n int64) bool { return n > 2 }})
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()

		r := lookupOne(ctx, fakeHost, server.addr, Options{})

		assertResolved(t, r)
		if r.Unmeasured || len(r.Samples) != 1 {
			t.Errorf("got %+v, want the 1 finished sample kept", r)
		}
	})
}

func TestMedian(t *testing.T) {
	cases := []struct {
		in   []time.Duration
		want time.Duration
	}{
		{[]time.Duration{5}, 5},
		{[]time.Duration{900, 10, 12}, 12},
		{[]time.Duration{20, 10}, 15},
		{[]time.Duration{40, 10, 30, 20}, 25},
	}
	for _, tc := range cases {
		if got := median(tc.in); got != tc.want {
			t.Errorf("median(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestLookupKeepsResolverOrder(t *testing.T) {
	first := startFakeDNS(t, &fakeDNS{})
	second := startFakeDNS(t, &fakeDNS{})
	resolvers := []string{first.addr, second.addr}

	results := Lookup(context.Background(), fakeHost, resolvers, Options{Samples: 1})

	if len(results) != 2 || results[0].Resolver != first.addr || results[1].Resolver != second.addr {
		t.Errorf("results = %+v, want one per resolver in order", results)
	}
}

func TestNewResolver(t *testing.T) {
	cases := []struct {
		name         string
		resolverAddr string
		preferGo     bool
		customDial   bool
	}{
		{name: "system goes through the OS", resolverAddr: SystemResolver},
		{name: "configured uses Go with the OS's servers", resolverAddr: ConfiguredResolver, preferGo: true},
		{name: "address overrides the server", resolverAddr: Cloudflare, preferGo: true, customDial: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newResolver(tc.resolverAddr)
			if r.PreferGo != tc.preferGo || (r.Dial != nil) != tc.customDial {
				t.Errorf("PreferGo = %t, custom Dial = %t; want %t, %t",
					r.PreferGo, r.Dial != nil, tc.preferGo, tc.customDial)
			}
		})
	}
}

// These cases exercise real resolvers, or a local port with nothing on it.
func TestLookupOne(t *testing.T) {
	cases := []struct {
		name         string
		host         string
		resolverAddr string
		timeout      time.Duration
		wantErr      bool
		skipShort    bool
	}{
		{
			name:         "resolvable host via system default",
			host:         "example.com",
			resolverAddr: SystemResolver,
			skipShort:    true,
		},
		{
			name:         "resolvable host via configured servers",
			host:         "example.com",
			resolverAddr: ConfiguredResolver,
			skipShort:    true,
		},
		{
			name:         "resolvable host via Cloudflare",
			host:         "example.com",
			resolverAddr: Cloudflare,
			skipShort:    true,
		},
		{
			name:         "unresolvable host",
			host:         "this-domain-should-not-exist-ever.invalid",
			resolverAddr: Google,
			wantErr:      true,
			skipShort:    true,
		},
		{
			name:         "nothing listening on the resolver port",
			host:         "example.com",
			resolverAddr: "127.0.0.1:1",
			timeout:      time.Second,
			wantErr:      true,
		},
		{
			name: "resolver never answers",
			host: "example.com",
			// 192.0.2.0/24 is reserved for documentation (RFC 5737).
			resolverAddr: "192.0.2.1:53",
			timeout:      500 * time.Millisecond,
			wantErr:      true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skipShort && testing.Short() {
				t.Skip("requires network access")
			}

			r := lookupOne(context.Background(), tc.host, tc.resolverAddr, Options{Timeout: tc.timeout})

			if tc.wantErr != (r.Err != nil) {
				t.Errorf("Err = %v, want error: %t", r.Err, tc.wantErr)
			}
			if !tc.wantErr && len(r.IPs) == 0 {
				t.Error("IPs is empty, want at least one address")
			}

			limit := tc.timeout
			if limit == 0 {
				limit = DefaultTimeout
			}
			for i, s := range r.Samples {
				if s.Duration > limit+time.Second {
					t.Errorf("sample %d took %v, want at most about %v", i, s.Duration, limit)
				}
			}
		})
	}
}

func TestBenchmarkHosts(t *testing.T) {
	seen := make(map[string]bool)
	for _, h := range BenchmarkHosts {
		if h == "" || h != strings.ToLower(h) || strings.ContainsAny(h, " /:") {
			t.Errorf("%q is not a plain lowercase hostname", h)
		}
		if seen[h] {
			t.Errorf("%q is listed twice", h)
		}
		seen[h] = true
	}
	if len(BenchmarkHosts) < 3 {
		t.Errorf("%d benchmark hostnames, want enough for a majority", len(BenchmarkHosts))
	}
}
