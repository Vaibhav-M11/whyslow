package tui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/Vaibhav-M11/whyslow/internal/diagnostic"
	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/present"
	"github.com/Vaibhav-M11/whyslow/internal/traceroute"
)

var (
	bold   = lipgloss.NewStyle().Bold(true)
	faint  = lipgloss.NewStyle().Faint(true)
	red    = lipgloss.NewStyle().Foreground(lipgloss.Color("1"))
	green  = lipgloss.NewStyle().Foreground(lipgloss.Color("2"))
	yellow = lipgloss.NewStyle().Foreground(lipgloss.Color("3"))
)

const (
	cellWidth = 12
	// Below fullTableHeight lines the DNS table shrinks to one line, so that
	// the hops, which are the part worth watching, are not pushed out. It
	// leaves room for the table and a route of about 15 hops.
	fullTableHeight = 34
	// minRouteLines is the route's title and a few hops. A long verdict also
	// shrinks the table if it would leave the route less than this.
	minRouteLines = 6
)

func (m model) View() tea.View {
	view := tea.NewView(m.render())
	view.AltScreen = true
	return view
}

func (m model) render() string {
	header := m.header()
	verdict := m.verdictSection()
	footer := m.footer()
	compact := m.height > 0 && m.height < fullTableHeight
	table := m.dnsSection(compact)

	// room is what is left for the route after the other sections and the
	// four blank lines between sections.
	room := 0
	if m.height > 0 {
		fixed := len(header) + len(verdict) + len(footer) + 4
		room = m.height - fixed - len(table)
		if room < minRouteLines && !compact {
			table = m.dnsSection(true)
			room = m.height - fixed - len(table)
		}
		room = max(room, 3)
	}

	var lines []string
	for _, section := range [][]string{header, table, m.routeSection(room), verdict} {
		lines = append(lines, section...)
		lines = append(lines, "")
	}
	lines = append(lines, footer...)

	content := strings.Join(lines, "\n")
	if m.width > 0 {
		content = lipgloss.NewStyle().MaxWidth(m.width).Render(content)
	}
	return content
}

func (m model) header() []string {
	target := m.progress.target
	if ip := m.progress.targetIP; ip != nil && ip.String() != target {
		target = fmt.Sprintf("%s (%s)", target, ip)
	}
	elapsed := m.took
	if m.report == nil {
		elapsed = m.now().Sub(m.started)
	}
	return []string{fmt.Sprintf("%s · %s   %s", bold.Render("whyslow"), target, faint.Render(seconds(elapsed)))}
}

func seconds(d time.Duration) string {
	return fmt.Sprintf("%ds", int(d/time.Second))
}

// mark shows whether a section is running, finished cleanly, or finished with
// something to read.
func (m model) mark(done, clean bool) string {
	switch {
	case !done:
		return m.spinner.View()
	case clean:
		return green.Render("✓")
	}
	return yellow.Render("!")
}

// pad fills s with spaces to the given width, ignoring styling codes.
func pad(s string, width int) string {
	return s + strings.Repeat(" ", max(width-lipgloss.Width(s), 0))
}

// dnsSection shows the lookup table, or a one-line summary when compact.
func (m model) dnsSection(compact bool) []string {
	p := m.progress
	total := len(p.hosts) * len(p.resolvers)
	lines := []string{fmt.Sprintf("%s %s  %d/%d lookups",
		m.mark(p.dnsDone, p.dnsNote == ""), bold.Render("DNS"), p.measured(), total)}

	if compact {
		var medians []string
		for _, resolver := range p.resolvers {
			medians = append(medians, present.Resolver(resolver)+" "+p.summary(resolver))
		}
		lines = m.wrap("", lines[0]+" · medians: "+strings.Join(medians, ", "))
	} else {
		hostWidth := len("hostname")
		for _, host := range p.hosts {
			hostWidth = max(hostWidth, len(host))
		}
		header := "  " + pad("hostname", hostWidth)
		for _, resolver := range p.resolvers {
			header += pad("  "+present.Resolver(resolver), cellWidth+2)
		}
		lines = append(lines, faint.Render(strings.TrimRight(header, " ")))

		for _, host := range p.hosts {
			row := "  " + pad(host, hostWidth)
			for _, resolver := range p.resolvers {
				row += "  " + pad(lookupCell(p.lookups, lookupKey{host, resolver}), cellWidth)
			}
			lines = append(lines, strings.TrimRight(row, " "))
		}
	}

	if p.dnsNote != "" {
		lines = append(lines, m.wrap("  ", p.dnsNote)...)
	}
	return lines
}

// summary is one resolver's median over the hostnames that answered, with a
// count of failures so that the median does not hide them.
func (p progress) summary(resolver string) string {
	var answered []time.Duration
	failed, arrived := 0, 0
	for _, host := range p.hosts {
		result, ok := p.lookups[lookupKey{host, resolver}]
		if !ok {
			continue
		}
		arrived++
		switch {
		case result.Unmeasured:
		case result.Err != nil:
			failed++
		default:
			answered = append(answered, result.Duration)
		}
	}

	if len(answered) == 0 {
		switch {
		case failed > 0:
			return red.Render("failed")
		case arrived == len(p.hosts):
			return faint.Render("not measured")
		}
		return faint.Render("…")
	}

	slices.Sort(answered)
	middle := len(answered) / 2
	median := answered[middle]
	if len(answered)%2 == 0 {
		median = (answered[middle-1] + median) / 2
	}
	text := present.Duration(median)
	if median > diagnostic.SlowLookup {
		text = yellow.Render(text)
	}
	if failed > 0 {
		text += red.Render(fmt.Sprintf(" (%d failed)", failed))
	}
	return text
}

func lookupCell(lookups map[lookupKey]dns.Result, key lookupKey) string {
	result, arrived := lookups[key]
	switch {
	case !arrived:
		return faint.Render("…")
	case result.Unmeasured:
		return faint.Render(present.Lookup(result))
	case result.Err != nil:
		return red.Render(present.Lookup(result))
	case result.Duration > diagnostic.SlowLookup:
		return yellow.Render(present.Lookup(result))
	}
	return present.Lookup(result)
}

// routeSection shows the trace. If maxLines is positive, earlier hops are left
// out to stay within it.
func (m model) routeSection(maxLines int) []string {
	p := m.progress
	title := fmt.Sprintf("%s %s", m.mark(p.traceDone, p.traceStop == traceroute.StopDestination), bold.Render("Route"))

	rows := make([]string, 0, len(p.hops))
	for _, h := range p.hops {
		median := ""
		if h.Address != traceroute.NoReply {
			median = present.Duration(h.RTT)
		}
		row := fmt.Sprintf("  %2d  %-15s  %7s  %s", h.TTL, h.Address, median, present.HopNote(h))
		rows = append(rows, strings.TrimRight(row, " "))
	}

	var tail []string
	if pending := m.pendingHop(); pending != "" {
		tail = append(tail, pending)
	}
	if p.traceNote != "" {
		tail = append(tail, m.wrap("  ", p.traceNote)...)
	}

	if room := maxLines - 1 - len(tail); maxLines > 0 && len(rows) > room {
		// One of the remaining lines says how many hops are hidden.
		shown := max(room-1, 1)
		hidden := len(rows) - shown
		rows = append([]string{faint.Render(fmt.Sprintf("      … %d earlier hops", hidden))}, rows[hidden:]...)
	}

	return append(append([]string{title}, rows...), tail...)
}

// pendingHop is the placeholder for what the trace is waiting on. A silent hop
// sends no event for several seconds, so it shows how long it has been.
func (m model) pendingHop() string {
	p := m.progress
	if p.traceDone {
		return ""
	}
	// The destination has answered or been ruled out; no more hops are coming.
	if n := len(p.hops); n > 0 && (p.hops[n-1].Final || present.HopNote(p.hops[n-1]) == "destination unreachable") {
		return ""
	}

	waited := ""
	if d := m.now().Sub(p.lastTrace); d >= time.Second {
		waited = faint.Render(" (" + seconds(d) + ")")
	}
	if len(p.hops) == 0 && p.targetIP == nil {
		return "      " + m.spinner.View() + " resolving target" + waited
	}
	return fmt.Sprintf("  %2d  %s waiting for a reply%s", len(p.hops)+1, m.spinner.View(), waited)
}

func (m model) verdictSection() []string {
	if m.report == nil {
		return []string{bold.Render("Verdict:") + " waiting for both checks to finish"}
	}

	d := m.report.Diagnosis
	style := red
	switch d.Verdict {
	case diagnostic.Healthy:
		style = green
	case diagnostic.Inconclusive:
		style = yellow
	}
	lines := []string{bold.Render("Verdict:") + " " + style.Bold(true).Render(d.Verdict.String())}
	if d.Verdict == diagnostic.Healthy {
		lines = append(lines, "  Every check ran and found no problem.")
	}
	for _, f := range d.Findings {
		lines = append(lines, m.wrap("  - ", f.Summary)...)
	}
	if len(d.Gaps) > 0 {
		lines = append(lines, "Not checked or not explained:")
		for _, gap := range d.Gaps {
			lines = append(lines, m.wrap("  - ", gap)...)
		}
	}
	return lines
}

// wrap breaks text to the terminal width, indenting continuation lines to
// match the prefix.
func (m model) wrap(prefix, text string) []string {
	if m.width <= 0 {
		return []string{prefix + text}
	}
	body := lipgloss.NewStyle().Width(max(m.width-len(prefix), 20)).Render(text)
	var lines []string
	for i, line := range strings.Split(body, "\n") {
		indent := prefix
		if i > 0 {
			indent = strings.Repeat(" ", len(prefix))
		}
		lines = append(lines, indent+strings.TrimRight(line, " "))
	}
	return lines
}

func (m model) footer() []string {
	switch {
	case m.report != nil:
		return []string{faint.Render("q quit · the full report is printed on exit")}
	case m.stopping:
		return []string{yellow.Render("stopping… press q again to exit now")}
	}
	return []string{faint.Render("q quit")}
}
