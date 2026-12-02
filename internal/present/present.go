// Package present formats measurements the same way for the plain-text report
// and the interactive view.
package present

import (
	"errors"
	"fmt"
	"time"

	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/traceroute"
)

// Duration formats a lookup or round trip time in milliseconds.
func Duration(d time.Duration) string {
	// Windows reports whole milliseconds, so a decimal would claim precision it lacks.
	if r := d.Round(100 * time.Microsecond); r < 10*time.Millisecond && r%time.Millisecond != 0 {
		return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond))
	}
	return fmt.Sprintf("%dms", d.Round(time.Millisecond)/time.Millisecond)
}

// Resolver names a DNS resolver address.
func Resolver(address string) string {
	switch address {
	case dns.ConfiguredResolver:
		return "your DNS"
	case dns.Cloudflare:
		return "Cloudflare"
	case dns.Google:
		return "Google"
	}
	return address
}

// Lookup formats one lookup result.
func Lookup(r dns.Result) string {
	switch {
	case r.Unmeasured:
		return "not measured"
	case r.Err != nil:
		return "failed"
	}
	return Duration(r.Duration)
}

// HopNote says what is notable about a hop, or nothing.
func HopNote(h traceroute.Hop) string {
	switch {
	case errors.Is(h.Err, traceroute.ErrUnreachable):
		return "destination unreachable"
	case errors.Is(h.Err, traceroute.ErrProbeFailed):
		return "probe failed"
	case h.Final:
		return "destination"
	}
	return ""
}
