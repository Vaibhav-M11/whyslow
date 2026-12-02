package cmd

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"whyslow/internal/diagnostic"
	"whyslow/internal/dns"
	"whyslow/internal/runner"
	"whyslow/internal/traceroute"
)

func writeReport(w io.Writer, r runner.Report) error {
	target := r.Target
	if r.TargetIP != nil && r.TargetIP.String() != r.Target {
		target = fmt.Sprintf("%s (%s)", r.Target, r.TargetIP)
	}
	fmt.Fprintf(w, "whyslow: %s\n\n", target)

	writeVerdict(w, r)
	writeDNS(w, r)
	writeRoute(w, r)
	return nil
}

func writeVerdict(w io.Writer, r runner.Report) {
	d := r.Diagnosis
	fmt.Fprintf(w, "Verdict: %v\n", d.Verdict)
	if d.Verdict == diagnostic.Healthy {
		fmt.Fprintln(w, "  Every check ran and found no problem.")
	}
	for _, f := range d.Findings {
		fmt.Fprintf(w, "  - %s\n", f.Summary)
	}
	if len(r.Hops) == 0 && r.TraceNote != "" {
		fmt.Fprintf(w, "  %s\n", r.TraceNote)
	}
	if len(d.Gaps) > 0 {
		fmt.Fprintln(w, "Not checked or not explained:")
		for _, g := range d.Gaps {
			fmt.Fprintf(w, "  - %s\n", g)
		}
	}
	fmt.Fprintln(w)
}

func resolverLabel(address string) string {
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

func writeDNS(w io.Writer, r runner.Report) {
	fmt.Fprintf(w, "DNS lookup time (median of %d lookups)\n", dns.DefaultSamples)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	header := []string{"  hostname"}
	for _, resolver := range r.Resolvers {
		header = append(header, resolverLabel(resolver))
	}
	fmt.Fprintln(tw, strings.Join(header, "\t"))
	for _, l := range r.Lookups {
		cells := []string{"  " + l.Host}
		for i := range r.Resolvers {
			cell := "-"
			if i < len(l.Results) {
				cell = lookupCell(l.Results[i])
			}
			cells = append(cells, cell)
		}
		fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	tw.Flush()
	if r.DNSNote != "" {
		fmt.Fprintf(w, "  %s\n", r.DNSNote)
	}
	fmt.Fprintln(w)
}

func lookupCell(r dns.Result) string {
	if r.Unmeasured {
		return "not measured"
	}
	if r.Err != nil {
		return "failed"
	}
	return formatDuration(r.Duration)
}

func formatDuration(d time.Duration) string {
	// Windows reports whole milliseconds, so a decimal would claim precision it lacks.
	if r := d.Round(100 * time.Microsecond); r < 10*time.Millisecond && r%time.Millisecond != 0 {
		return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond))
	}
	return fmt.Sprintf("%dms", d.Round(time.Millisecond)/time.Millisecond)
}

func writeRoute(w io.Writer, r runner.Report) {
	if len(r.Hops) == 0 {
		fmt.Fprintln(w, "Route")
		fmt.Fprintln(w, "  No route was measured. See the note under the verdict.")
		return
	}

	fmt.Fprintf(w, "Route (median of %d probes per hop; * is no answer)\n", traceroute.DefaultProbes)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, h := range r.Hops {
		var probes []string
		for _, p := range h.Probes {
			if p.Address == traceroute.NoReply {
				probes = append(probes, traceroute.NoReply)
			} else {
				probes = append(probes, formatDuration(p.RTT))
			}
		}
		median := ""
		if h.Address != traceroute.NoReply {
			median = formatDuration(h.RTT)
		}
		// The note is left off when empty, so the line does not end in padding.
		fmt.Fprintf(tw, "  %d\t%s\t%s\t(%s)", h.TTL, h.Address, median, strings.Join(probes, " "))
		if note := hopNote(h); note != "" {
			fmt.Fprintf(tw, "\t%s", note)
		}
		fmt.Fprintln(tw)
	}
	tw.Flush()
	if r.TraceNote != "" {
		fmt.Fprintf(w, "  %s\n", r.TraceNote)
	}
}

func hopNote(h traceroute.Hop) string {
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
