package cmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Vaibhav-M11/whyslow/internal/diagnostic"
	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/runner"
	"github.com/Vaibhav-M11/whyslow/internal/traceroute"
	"github.com/Vaibhav-M11/whyslow/internal/tui"
)

const ms = time.Millisecond

func healthyReport() runner.Report {
	r := runner.Report{
		Target:    "example.test",
		TargetIP:  net.IPv4(203, 0, 113, 7),
		Resolvers: runner.Resolvers,
		Hops: []traceroute.Hop{
			{TTL: 1, Address: "198.51.100.1", RTT: 3 * ms, Probes: []traceroute.Probe{{Address: "198.51.100.1", RTT: 2 * ms}, {Address: "198.51.100.1", RTT: 3 * ms}, {Address: "198.51.100.1", RTT: 4 * ms}}},
			{TTL: 2, Address: traceroute.NoReply, Probes: []traceroute.Probe{{Address: traceroute.NoReply}, {Address: traceroute.NoReply}, {Address: traceroute.NoReply}}},
			{TTL: 3, Address: "203.0.113.7", RTT: 5 * ms, Final: true, Probes: []traceroute.Probe{{Address: "203.0.113.7", RTT: 5 * ms}, {Address: traceroute.NoReply}, {Address: "203.0.113.7", RTT: 5 * ms}}},
		},
	}
	for _, host := range dns.BenchmarkHosts {
		r.Lookups = append(r.Lookups, diagnostic.HostLookup{Host: host, Results: []dns.Result{
			{Resolver: dns.ConfiguredResolver, Duration: 5800 * time.Microsecond},
			{Resolver: dns.Cloudflare, Duration: 12 * ms},
			{Resolver: dns.Google, Duration: 14 * ms},
		}})
	}
	r.Diagnosis = diagnostic.Diagnose(r.Lookups, r.Hops)
	return r
}

func execute(t *testing.T, run runFunc, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := newRootCmd(run)
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	err = cmd.Execute()
	return out.String(), errOut.String(), err
}

func TestHealthyOutput(t *testing.T) {
	var gotTarget string
	run := func(_ context.Context, target string, _ func(runner.Event)) (runner.Report, error) {
		gotTarget = target
		return healthyReport(), nil
	}

	out, _, err := execute(t, run, "--plain", "example.test")
	if err != nil {
		t.Fatal(err)
	}

	if gotTarget != "example.test" {
		t.Errorf("target = %q, want the argument", gotTarget)
	}
	for _, want := range []string{
		"whyslow: example.test (203.0.113.7)",
		"Verdict: healthy",
		"Every check ran and found no problem.",
		"hostname",
		"your DNS",
		"Cloudflare",
		"mariadb.org",
		"5.8ms",
		"12ms",
		"(2ms 3ms 4ms)",
		"(* * *)",
		"destination",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestDefaultTarget(t *testing.T) {
	var gotTarget string
	run := func(_ context.Context, target string, _ func(runner.Event)) (runner.Report, error) {
		gotTarget = target
		return healthyReport(), nil
	}

	if _, _, err := execute(t, run); err != nil {
		t.Fatal(err)
	}
	if gotTarget != runner.DefaultTarget {
		t.Errorf("target = %q, want %q", gotTarget, runner.DefaultTarget)
	}
}

func TestSkippedTraceIsExplained(t *testing.T) {
	report := healthyReport()
	report.Hops = nil
	report.TraceNote = "Traceroute skipped: it needs raw ICMP sockets, which require root. The diagnosis uses DNS only."
	report.Diagnosis = diagnostic.Diagnose(report.Lookups, nil)
	run := func(context.Context, string, func(runner.Event)) (runner.Report, error) { return report, nil }

	out, _, err := execute(t, run)
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"Verdict: inconclusive",
		"Not checked or not explained:",
		"no traceroute was run",
		"No route was measured",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestFindingsAndFailuresAreShown(t *testing.T) {
	report := healthyReport()
	for i := range report.Lookups {
		report.Lookups[i].Results[0] = dns.Result{Resolver: dns.ConfiguredResolver, Err: errors.New("timed out")}
	}
	report.Diagnosis = diagnostic.Diagnose(report.Lookups, report.Hops)
	run := func(context.Context, string, func(runner.Event)) (runner.Report, error) { return report, nil }

	out, _, err := execute(t, run)
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"Verdict: DNS-bound", "Your DNS server is slow", "failed"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestInterruptedAndFailedRuns(t *testing.T) {
	_, _, err := execute(t, func(context.Context, string, func(runner.Event)) (runner.Report, error) {
		return runner.Report{}, context.Canceled
	})
	if err == nil || err.Error() != "interrupted" {
		t.Errorf("err = %v, want \"interrupted\"", err)
	}

	boom := errors.New("boom")
	_, _, err = execute(t, func(context.Context, string, func(runner.Event)) (runner.Report, error) { return runner.Report{}, boom })
	if !errors.Is(err, boom) {
		t.Errorf("err = %v, want the run's error", err)
	}
}

func TestTooManyArguments(t *testing.T) {
	_, _, err := execute(t, func(context.Context, string, func(runner.Event)) (runner.Report, error) { return healthyReport(), nil }, "a", "b")
	if err == nil {
		t.Error("two targets were accepted")
	}
}

func TestNoTrailingSpaces(t *testing.T) {
	var out bytes.Buffer
	if err := writeReport(&out, healthyReport()); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if line != strings.TrimRight(line, " ") {
			t.Errorf("line has trailing spaces: %q", line)
		}
	}
}

func TestSkipNoteComesBeforeTheDNSTable(t *testing.T) {
	report := healthyReport()
	report.Hops = nil
	report.TraceNote = "Traceroute skipped: needs root."
	var out bytes.Buffer
	if err := writeReport(&out, report); err != nil {
		t.Fatal(err)
	}
	note, table := strings.Index(out.String(), "Traceroute skipped"), strings.Index(out.String(), "DNS lookup time")
	if note < 0 || table < 0 || note > table {
		t.Errorf("the skip note (at %d) should come before the DNS table (at %d):\n%s", note, table, out.String())
	}
}

func TestWhyTheTraceEndedIsShownWithTheRoute(t *testing.T) {
	report := healthyReport()
	report.Hops = report.Hops[:2]
	report.TraceStop = traceroute.StopSilence
	report.TraceNote = "Traceroute stopped after 8 hops in a row without an answer."
	report.Diagnosis = diagnostic.Diagnose(report.Lookups, report.Hops)
	var out bytes.Buffer
	if err := writeReport(&out, report); err != nil {
		t.Fatal(err)
	}

	text := out.String()
	route, note := strings.Index(text, "Route ("), strings.Index(text, "Traceroute stopped after 8 hops")
	if route < 0 || note < route {
		t.Errorf("the note should follow the route table (route at %d, note at %d):\n%s", route, note, text)
	}
	if strings.Contains(text, "No route was measured") {
		t.Error("said no route was measured, although hops were recorded")
	}
}

func TestUnmeasuredLookupsAreShownAsSuch(t *testing.T) {
	report := healthyReport()
	for i := 5; i < len(report.Lookups); i++ {
		for j := range report.Lookups[i].Results {
			report.Lookups[i].Results[j] = dns.Result{Resolver: report.Resolvers[j], Unmeasured: true}
		}
	}
	report.DNSNote = "DNS measurement stopped at its 30s time limit: 9 of 24 lookups were not measured."
	report.Diagnosis = diagnostic.Diagnose(report.Lookups, report.Hops)
	var out bytes.Buffer
	if err := writeReport(&out, report); err != nil {
		t.Fatal(err)
	}

	text := out.String()
	if got := strings.Count(text, "not measured"); got < len(dns.BenchmarkHosts[5:])*len(report.Resolvers) {
		t.Errorf("%d unmeasured cells shown, want one per unmeasured lookup:\n%s", got, text)
	}
	if strings.Contains(text, "failed") {
		t.Errorf("an unmeasured lookup was shown as failed:\n%s", text)
	}
	table, note, route := strings.Index(text, "hostname"), strings.Index(text, "30s time limit"), strings.Index(text, "Route (")
	if table < 0 || note < table || note > route {
		t.Errorf("the budget note should sit between the DNS table and the route (table %d, note %d, route %d)", table, note, route)
	}
}

func TestProgressGoesToStderr(t *testing.T) {
	cases := []struct {
		name  string
		stop  traceroute.StopReason
		trace string
	}{
		{"trace ran", traceroute.StopDestination, "Traceroute finished."},
		{"trace hit a limit", traceroute.StopSilence, "Traceroute finished."},
		{"trace skipped or failed", traceroute.StopNone, "Traceroute did not complete."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := func(_ context.Context, _ string, onEvent func(runner.Event)) (runner.Report, error) {
				onEvent(runner.LookupDone{Host: "mariadb.org"})
				onEvent(runner.HopDone{})
				onEvent(runner.TraceDone{Stop: tc.stop})
				onEvent(runner.DNSDone{})
				return healthyReport(), nil
			}

			out, errOut, err := execute(t, run)
			if err != nil {
				t.Fatal(err)
			}

			want := "Measuring DNS and tracing the route to 8.8.8.8...\n" + tc.trace + "\nDNS lookups finished.\n"
			if errOut != want {
				t.Errorf("stderr = %q, want %q", errOut, want)
			}
			if strings.Contains(out, "finished") || !strings.HasPrefix(out, "whyslow: ") {
				t.Errorf("stdout should hold only the report:\n%s", out)
			}
		})
	}
}

func TestNoProgressAfterAnInterrupt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var w bytes.Buffer
	progress := printProgress(ctx, &w)

	progress(runner.DNSDone{})
	progress(runner.TraceDone{})

	if w.Len() != 0 {
		t.Errorf("printed %q although the run was interrupted", w.String())
	}
}

// fakeTerminal pretends stdout is a terminal and records use of the view.
func fakeTerminal(t *testing.T, report runner.Report, viewErr error) (used *bool) {
	t.Helper()
	oldTerminal, oldView := isTerminal, interactiveView
	t.Cleanup(func() { isTerminal, interactiveView = oldTerminal, oldView })
	used = new(bool)
	isTerminal = func(io.Writer) bool { return true }
	interactiveView = func(context.Context, string, runFunc) (runner.Report, error) {
		*used = true
		return report, viewErr
	}
	return used
}

func healthyRun(context.Context, string, func(runner.Event)) (runner.Report, error) {
	return healthyReport(), nil
}

func TestTerminalUsesTheViewThenPrintsTheReport(t *testing.T) {
	used := fakeTerminal(t, healthyReport(), nil)

	out, errOut, err := execute(t, healthyRun)
	if err != nil {
		t.Fatal(err)
	}
	if !*used {
		t.Error("the interactive view was not used")
	}
	if !strings.HasPrefix(out, "whyslow: example.test") || !strings.Contains(out, "Verdict: healthy") {
		t.Errorf("the plain report was not printed after the view:\n%s", out)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want nothing in interactive mode", errOut)
	}
}

func TestPlainFlagAndPipedOutputSkipTheView(t *testing.T) {
	t.Run("--plain in a terminal", func(t *testing.T) {
		used := fakeTerminal(t, healthyReport(), nil)
		out, _, err := execute(t, healthyRun, "--plain")
		if err != nil || *used || !strings.Contains(out, "Verdict: healthy") {
			t.Errorf("view used = %t, err = %v, out:\n%s", *used, err, out)
		}
	})

	t.Run("output is not a terminal", func(t *testing.T) {
		used := fakeTerminal(t, healthyReport(), nil)
		isTerminal = func(io.Writer) bool { return false }
		out, errOut, err := execute(t, healthyRun)
		if err != nil || *used || !strings.Contains(out, "Verdict: healthy") || !strings.Contains(errOut, "Measuring") {
			t.Errorf("view used = %t, err = %v, stderr %q, out:\n%s", *used, err, errOut, out)
		}
	})
}

func TestQuittingTheViewEarlyPrintsNoReport(t *testing.T) {
	fakeTerminal(t, runner.Report{}, context.Canceled)

	out, _, err := execute(t, healthyRun)
	if err == nil || err.Error() != "interrupted" {
		t.Errorf("err = %v, want \"interrupted\"", err)
	}
	if strings.Contains(out, "Verdict") {
		t.Errorf("a report was printed for an interrupted run:\n%s", out)
	}
}

func TestRealTerminalCheckRejectsBuffersAndFiles(t *testing.T) {
	if isTerminal(&bytes.Buffer{}) {
		t.Error("a buffer is not a terminal")
	}
	f, err := os.Create(t.TempDir() + "/out.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isTerminal(f) {
		t.Error("a file is not a terminal")
	}
}

func TestLeavingTheViewIsACleanExit(t *testing.T) {
	fakeTerminal(t, runner.Report{}, tui.ErrQuit)

	out, errOut, err := execute(t, healthyRun)
	if err != nil {
		t.Errorf("err = %v, want none: quitting is not a failure", err)
	}
	if out != "" || errOut != "" {
		t.Errorf("stdout %q, stderr %q; want nothing at all", out, errOut)
	}
}
