package cmd

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/Vaibhav-M11/whyslow/internal/diagnostic"
	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/present"
	"github.com/Vaibhav-M11/whyslow/internal/runner"
	"github.com/Vaibhav-M11/whyslow/internal/traceroute"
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

func writeDNS(w io.Writer, r runner.Report) {
	fmt.Fprintf(w, "DNS lookup time (median of %d lookups)\n", dns.DefaultSamples)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	header := []string{"  hostname"}
	for _, resolver := range r.Resolvers {
		header = append(header, present.Resolver(resolver))
	}
	fmt.Fprintln(tw, strings.Join(header, "\t"))
	for _, l := range r.Lookups {
		cells := []string{"  " + l.Host}
		for i := range r.Resolvers {
			cell := "-"
			if i < len(l.Results) {
				cell = present.Lookup(l.Results[i])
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
				probes = append(probes, present.Duration(p.RTT))
			}
		}
		median := ""
		if h.Address != traceroute.NoReply {
			median = present.Duration(h.RTT)
		}
		// The note is left off when empty, so the line does not end in padding.
		fmt.Fprintf(tw, "  %d\t%s\t%s\t(%s)", h.TTL, h.Address, median, strings.Join(probes, " "))
		if note := present.HopNote(h); note != "" {
			fmt.Fprintf(tw, "\t%s", note)
		}
		fmt.Fprintln(tw)
	}
	tw.Flush()
	if r.TraceNote != "" {
		fmt.Fprintf(w, "  %s\n", r.TraceNote)
	}
}
