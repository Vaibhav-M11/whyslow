package present

import (
	"errors"
	"testing"
	"time"

	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/traceroute"
)

func TestDuration(t *testing.T) {
	const ms = time.Millisecond
	for d, want := range map[time.Duration]string{
		500 * time.Microsecond:   "0.5ms",
		4 * ms:                   "4ms",
		9960 * time.Microsecond:  "10ms",
		5800 * time.Microsecond:  "5.8ms",
		10 * ms:                  "10ms",
		14400 * time.Microsecond: "14ms",
		602 * ms:                 "602ms",
	} {
		if got := Duration(d); got != want {
			t.Errorf("Duration(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestResolver(t *testing.T) {
	for address, want := range map[string]string{
		dns.ConfiguredResolver: "your DNS",
		dns.Cloudflare:         "Cloudflare",
		dns.Google:             "Google",
		"192.0.2.1:53":         "192.0.2.1:53",
	} {
		if got := Resolver(address); got != want {
			t.Errorf("Resolver(%q) = %q, want %q", address, got, want)
		}
	}
}

func TestLookup(t *testing.T) {
	cases := []struct {
		result dns.Result
		want   string
	}{
		{dns.Result{Duration: 12 * time.Millisecond}, "12ms"},
		{dns.Result{Err: errors.New("timeout")}, "failed"},
		{dns.Result{Unmeasured: true}, "not measured"},
	}
	for _, tc := range cases {
		if got := Lookup(tc.result); got != tc.want {
			t.Errorf("Lookup(%+v) = %q, want %q", tc.result, got, tc.want)
		}
	}
}

func TestHopNote(t *testing.T) {
	cases := []struct {
		hop  traceroute.Hop
		want string
	}{
		{traceroute.Hop{}, ""},
		{traceroute.Hop{Final: true}, "destination"},
		{traceroute.Hop{Err: traceroute.ErrProbeFailed}, "probe failed"},
		{traceroute.Hop{Final: true, Err: traceroute.ErrUnreachable}, "destination unreachable"},
	}
	for _, tc := range cases {
		if got := HopNote(tc.hop); got != tc.want {
			t.Errorf("HopNote(%+v) = %q, want %q", tc.hop, got, tc.want)
		}
	}
}
