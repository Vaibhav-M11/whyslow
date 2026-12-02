package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/Vaibhav-M11/whyslow/internal/diagnostic"
	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/runner"
	"github.com/Vaibhav-M11/whyslow/internal/traceroute"
)

const ms = time.Millisecond

var testIP = net.IPv4(203, 0, 113, 7)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func testModel(cancelled *bool) (model, *clock) {
	c := &clock{t: time.Unix(1000, 0)}
	cancel := func() {
		if cancelled != nil {
			*cancelled = true
		}
	}
	return newModel("example.test", cancel, c.now), c
}

func update(t *testing.T, m model, msg tea.Msg) (model, tea.Cmd) {
	t.Helper()
	next, cmd := m.Update(msg)
	return next.(model), cmd
}

func send(t *testing.T, m model, events ...runner.Event) model {
	t.Helper()
	for _, e := range events {
		m, _ = update(t, m, eventMsg{e})
	}
	return m
}

func screen(m model) string { return ansi.Strip(m.View().Content) }

func quits(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	_, ok := cmd().(tea.QuitMsg)
	return ok
}

var (
	keyQ     = tea.KeyPressMsg{Code: 'q', Text: "q"}
	keyEsc   = tea.KeyPressMsg{Code: tea.KeyEscape}
	keyCtrlC = tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
)

func hop(ttl int, rtt time.Duration) traceroute.Hop {
	return traceroute.Hop{TTL: ttl, Address: fmt.Sprintf("198.51.100.%d", ttl), RTT: rtt}
}

func lookup(host, resolver string, d time.Duration) runner.LookupDone {
	return runner.LookupDone{Host: host, Result: dns.Result{Resolver: resolver, Duration: d}}
}

// finished is a report with every lookup measured and a trace of n hops.
func finished(n int) runner.Report {
	r := runner.Report{
		Target: "example.test", TargetIP: testIP, Resolvers: runner.Resolvers,
		TraceStop: traceroute.StopDestination,
	}
	for _, host := range dns.BenchmarkHosts {
		l := diagnostic.HostLookup{Host: host}
		for _, resolver := range runner.Resolvers {
			l.Results = append(l.Results, dns.Result{Resolver: resolver, Duration: 12 * ms})
		}
		r.Lookups = append(r.Lookups, l)
	}
	for ttl := 1; ttl <= n; ttl++ {
		h := hop(ttl, 5*ms)
		h.Final = ttl == n
		r.Hops = append(r.Hops, h)
	}
	r.Diagnosis = diagnostic.Diagnose(r.Lookups, r.Hops)
	return r
}

func TestApplyRecordsEveryEvent(t *testing.T) {
	start := time.Unix(0, 0)
	p := newProgress("example.test", []string{"a.test"}, runner.Resolvers, start)

	p.apply(runner.TargetResolved{IP: testIP}, start.Add(time.Second))
	p.apply(runner.HopDone{Hop: hop(1, 3*ms)}, start.Add(2*time.Second))
	p.apply(lookup("a.test", dns.Cloudflare, 9*ms), start.Add(3*time.Second))

	if !p.targetIP.Equal(testIP) || len(p.hops) != 1 || p.measured() != 1 {
		t.Errorf("progress = %+v", p)
	}
	if !p.lastTrace.Equal(start.Add(2 * time.Second)) {
		t.Errorf("lastTrace = %v: only trace events should move it", p.lastTrace)
	}

	p.apply(runner.DNSDone{Note: "ran out"}, start)
	p.apply(runner.TraceDone{Stop: traceroute.StopSilence, Note: "silent"}, start)
	if !p.dnsDone || p.dnsNote != "ran out" || !p.traceDone || p.traceStop != traceroute.StopSilence || p.traceNote != "silent" {
		t.Errorf("progress = %+v", p)
	}
}

func TestEarlyViewShowsWhatIsPending(t *testing.T) {
	m, c := testModel(nil)

	text := screen(m)
	for _, want := range []string{
		"whyslow · example.test", "DNS  0/24 lookups", "hostname", "your DNS", "mariadb.org", "…",
		"resolving target", "Verdict: waiting for both checks to finish", "q quit",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("view lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "(0s)") {
		t.Errorf("no wait should be shown yet:\n%s", text)
	}

	c.advance(3 * time.Second)
	if text := screen(m); !strings.Contains(text, "resolving target (3s)") {
		t.Errorf("view lacks the wait:\n%s", text)
	}
}

func TestPendingRowCountsSinceTheLastHop(t *testing.T) {
	m, c := testModel(nil)
	c.advance(10 * time.Second)
	m = send(t, m, runner.TargetResolved{IP: testIP}, runner.HopDone{Hop: hop(1, 3*ms)})
	c.advance(4 * time.Second)
	m = send(t, m, lookup("mariadb.org", dns.ConfiguredResolver, 7*ms))

	text := screen(m)
	for _, want := range []string{"198.51.100.1", "3ms", "waiting for a reply (4s)", "DNS  1/24 lookups", "7ms", "(203.0.113.7)", "14s"} {
		if !strings.Contains(text, want) {
			t.Errorf("view lacks %q:\n%s", want, text)
		}
	}
	if !strings.Contains(text, "   2  ") {
		t.Errorf("the pending row should be numbered as hop 2:\n%s", text)
	}
}

func TestPendingRowGoesAway(t *testing.T) {
	final := hop(1, 3*ms)
	final.Final = true
	unreachable := hop(1, 3*ms)
	unreachable.Err = traceroute.ErrUnreachable

	cases := map[string]struct {
		events []runner.Event
		want   string
	}{
		"destination answered": {[]runner.Event{runner.HopDone{Hop: final}}, "destination"},
		"unreachable":          {[]runner.Event{runner.HopDone{Hop: unreachable}}, "destination unreachable"},
		"trace skipped":        {[]runner.Event{runner.TraceDone{Note: "Traceroute skipped: needs root."}}, "Traceroute skipped: needs root."},
		"stopped by a limit":   {[]runner.Event{runner.HopDone{Hop: hop(1, ms)}, runner.TraceDone{Stop: traceroute.StopBudget, Note: "time limit"}}, "time limit"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			m, _ := testModel(nil)
			text := screen(send(t, m, tc.events...))
			if strings.Contains(text, "waiting for a reply") || strings.Contains(text, "resolving target") {
				t.Errorf("a pending row is still shown:\n%s", text)
			}
			if !strings.Contains(text, tc.want) {
				t.Errorf("view lacks %q:\n%s", tc.want, text)
			}
		})
	}
}

func TestCellsShowFailedAndUnmeasured(t *testing.T) {
	m, _ := testModel(nil)
	m = send(t, m,
		runner.LookupDone{Host: "mariadb.org", Result: dns.Result{Resolver: dns.ConfiguredResolver, Err: errors.New("x")}},
		runner.LookupDone{Host: "mariadb.org", Result: dns.Result{Resolver: dns.Cloudflare, Unmeasured: true}},
		runner.DNSDone{Note: "DNS measurement stopped at its 30s time limit."},
	)

	text := screen(m)
	for _, want := range []string{"failed", "not measured", "DNS  1/24 lookups", "30s time limit"} {
		if !strings.Contains(text, want) {
			t.Errorf("view lacks %q:\n%s", want, text)
		}
	}
}

func TestDoneShowsTheVerdictFromTheReport(t *testing.T) {
	m, c := testModel(nil)
	// Something the events said that the report does not: the report wins.
	m = send(t, m, runner.HopDone{Hop: hop(9, ms)})
	c.advance(12 * time.Second)

	m, cmd := update(t, m, doneMsg{report: finished(3)})
	if quits(cmd) {
		t.Fatal("the view should stay open until the user quits")
	}
	c.advance(time.Minute)

	text := screen(m)
	for _, want := range []string{"Verdict: healthy", "Every check ran and found no problem.", "DNS  24/24 lookups", "198.51.100.3", "full report is printed on exit", "12s"} {
		if !strings.Contains(text, want) {
			t.Errorf("view lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "198.51.100.9") || strings.Contains(text, "waiting") || strings.Contains(text, "72s") {
		t.Errorf("view holds stale hops, a pending row or a running clock:\n%s", text)
	}
	if _, cmd := update(t, m, spinner.TickMsg{}); cmd != nil {
		t.Error("the spinner keeps ticking after the run finished")
	}
}

func TestFindingsAndGapsAreWrappedToTheWidth(t *testing.T) {
	report := finished(3)
	report.Diagnosis = diagnostic.Diagnosis{
		Verdict:  diagnostic.DNSBound,
		Findings: []diagnostic.Finding{{Verdict: diagnostic.DNSBound, Summary: strings.Repeat("slow lookups ", 20) + "ENDOFFINDING"}},
		Gaps:     []string{strings.Repeat("not checked ", 20) + "ENDOFGAP"},
	}
	m, _ := testModel(nil)
	m, _ = update(t, m, tea.WindowSizeMsg{Width: 60, Height: 60})
	m, _ = update(t, m, doneMsg{report: report})

	text := screen(m)
	for _, want := range []string{"Verdict: DNS-bound", "ENDOFFINDING", "ENDOFGAP"} {
		if !strings.Contains(text, want) {
			t.Errorf("view lacks %q (cut off rather than wrapped?):\n%s", want, text)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if w := lipgloss.Width(line); w > 60 {
			t.Errorf("line is %d wide: %q", w, line)
		}
	}
}

func TestShortTerminalKeepsTheLatestHopsAndTheVerdict(t *testing.T) {
	for _, height := range []int{24, 30, 40, 60} {
		t.Run(fmt.Sprintf("height %d", height), func(t *testing.T) {
			m, _ := testModel(nil)
			m, _ = update(t, m, tea.WindowSizeMsg{Width: 80, Height: height})
			m, _ = update(t, m, doneMsg{report: finished(30)})

			text := screen(m)
			if lines := strings.Count(text, "\n") + 1; lines > height {
				t.Errorf("view is %d lines on a %d line terminal:\n%s", lines, height, text)
			}
			for _, want := range []string{"198.51.100.30", "Verdict: healthy", "q quit"} {
				if !strings.Contains(text, want) {
					t.Errorf("view lacks %q:\n%s", want, text)
				}
			}
			if height < 45 && !strings.Contains(text, "earlier hops") {
				t.Errorf("view does not say hops were left out:\n%s", text)
			}
		})
	}
}

func TestHiddenHopCountIsRight(t *testing.T) {
	m, _ := testModel(nil)
	m, _ = update(t, m, tea.WindowSizeMsg{Width: 80, Height: 24})
	m, _ = update(t, m, doneMsg{report: finished(30)})

	text := screen(m)
	shown := strings.Count(text, "198.51.100.")
	if want := fmt.Sprintf("… %d earlier hops", 30-shown); !strings.Contains(text, want) {
		t.Errorf("%d hops shown, want the view to say %q:\n%s", shown, want, text)
	}
}

func TestVeryShortTerminalDropsTheDNSTableFirst(t *testing.T) {
	m, _ := testModel(nil)
	m, _ = update(t, m, tea.WindowSizeMsg{Width: 80, Height: 16})
	m, _ = update(t, m, doneMsg{report: finished(30)})

	text := screen(m)
	if strings.Contains(text, "mariadb.org") || !strings.Contains(text, "DNS  24/24 lookups") {
		t.Errorf("want the table reduced to its title:\n%s", text)
	}
	if !strings.Contains(text, "Verdict: healthy") || strings.Count(text, "\n")+1 > 16 {
		t.Errorf("the verdict should fit:\n%s", text)
	}
}

func TestQuitKeys(t *testing.T) {
	for name, key := range map[string]tea.KeyPressMsg{"q": keyQ, "esc": keyEsc, "ctrl+c": keyCtrlC} {
		t.Run(name, func(t *testing.T) {
			cancelled := false
			m, _ := testModel(&cancelled)

			m, cmd := update(t, m, key)
			if !cancelled || quits(cmd) || !strings.Contains(screen(m), "stopping…") {
				t.Fatalf("first press: cancelled = %t, quit = %t; want cancel and wait:\n%s", cancelled, quits(cmd), screen(m))
			}
			if _, cmd := update(t, m, key); !quits(cmd) {
				t.Error("second press did not quit")
			}
			if _, cmd := update(t, m, doneMsg{err: context.Canceled}); !quits(cmd) {
				t.Error("did not quit when the cancelled run finished")
			}

			done, _ := testModel(nil)
			done, _ = update(t, done, doneMsg{report: finished(2)})
			if _, cmd := update(t, done, key); !quits(cmd) {
				t.Error("one press after the run did not quit")
			}
		})
	}
}

func TestOtherKeysDoNothing(t *testing.T) {
	cancelled := false
	m, _ := testModel(&cancelled)
	if _, cmd := update(t, m, tea.KeyPressMsg{Code: 'x', Text: "x"}); cmd != nil || cancelled {
		t.Error("an unrelated key had an effect")
	}
}

// headless runs the real program with no terminal, taking keys from a pipe.
func headless(t *testing.T, run RunFunc) (keys io.Writer, result <-chan error, report *runner.Report) {
	t.Helper()
	input, keyboard := io.Pipe()
	t.Cleanup(func() { keyboard.Close() })
	done := make(chan error, 1)
	report = new(runner.Report)
	go func() {
		r, err := Run(context.Background(), "example.test", run,
			tea.WithInput(input), tea.WithOutput(io.Discard), tea.WithoutSignalHandler(),
			tea.WithoutRenderer(), tea.WithWindowSize(100, 40))
		*report = r
		done <- err
	}()
	return keyboard, done, report
}

func wait(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the program did not exit")
		return nil
	}
}

func TestRunReturnsTheReportAfterQuitting(t *testing.T) {
	returned := make(chan struct{})
	keys, result, report := headless(t, func(_ context.Context, _ string, onEvent func(runner.Event)) (runner.Report, error) {
		defer close(returned)
		onEvent(lookup("mariadb.org", dns.Cloudflare, ms))
		onEvent(runner.HopDone{Hop: hop(1, ms)})
		return finished(3), nil
	})
	<-returned
	time.Sleep(100 * time.Millisecond) // let the program take the report in
	fmt.Fprint(keys, "q")

	if err := wait(t, result); err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(report.Hops) != 3 || report.Diagnosis.Verdict != diagnostic.Healthy {
		t.Errorf("report = %+v", report)
	}
}

func TestQuittingMidRunCancelsAndWaits(t *testing.T) {
	started := make(chan struct{})
	var woundDown bool
	keys, result, _ := headless(t, func(ctx context.Context, _ string, _ func(runner.Event)) (runner.Report, error) {
		close(started)
		<-ctx.Done()
		time.Sleep(100 * time.Millisecond) // a probe still in flight
		woundDown = true
		return runner.Report{}, ctx.Err()
	})
	<-started
	fmt.Fprint(keys, "q")

	if err := wait(t, result); !errors.Is(err, ErrQuit) {
		t.Errorf("err = %v, want ErrQuit", err)
	}
	if !woundDown {
		t.Error("Run returned before the measuring had finished")
	}
}

func TestSecondPressDoesNotWait(t *testing.T) {
	started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(release) })
	keys, result, _ := headless(t, func(ctx context.Context, _ string, _ func(runner.Event)) (runner.Report, error) {
		close(started)
		<-ctx.Done()
		close(cancelled)
		<-release // never winds down while the test is looking
		return runner.Report{}, ctx.Err()
	})
	<-started
	fmt.Fprint(keys, "q")
	<-cancelled
	fmt.Fprint(keys, "q")

	if err := wait(t, result); !errors.Is(err, ErrQuit) {
		t.Errorf("err = %v, want ErrQuit", err)
	}
}

func TestRunReportsAFailedRun(t *testing.T) {
	boom := errors.New("boom")
	_, result, _ := headless(t, func(context.Context, string, func(runner.Event)) (runner.Report, error) {
		return runner.Report{}, boom
	})

	if err := wait(t, result); !errors.Is(err, boom) {
		t.Errorf("err = %v, want boom", err)
	}
}

func sized(t *testing.T, height int) model {
	t.Helper()
	m, _ := testModel(nil)
	m, _ = update(t, m, tea.WindowSizeMsg{Width: 80, Height: height})
	return m
}

// words joins wrapped lines, so a check does not depend on where they break.
func words(m model) string { return strings.Join(strings.Fields(screen(m)), " ") }

func TestDNSTableShrinksBelowTheHeightThreshold(t *testing.T) {
	for height, wantTable := range map[int]bool{24: false, fullTableHeight - 1: false, fullTableHeight: true, 60: true} {
		m, _ := update(t, sized(t, height), doneMsg{report: finished(13)})
		table := strings.Contains(screen(m), "mariadb.org")
		summary := strings.Contains(words(m), "medians: your DNS 12ms, Cloudflare 12ms, Google 12ms")
		if table != wantTable || summary == wantTable {
			t.Errorf("height %d: table = %t, summary = %t; want table %t:\n%s", height, table, summary, wantTable, screen(m))
		}
	}
}

// The case that prompted the summary line.
func TestAllHopsOfATypicalRouteFitIn80x24(t *testing.T) {
	m, _ := update(t, sized(t, 24), doneMsg{report: finished(13)})

	text := screen(m)
	if got := strings.Count(text, "198.51.100."); got != 13 || strings.Contains(text, "earlier hops") {
		t.Errorf("%d of 13 hops shown:\n%s", got, text)
	}
	if !strings.Contains(text, "Verdict: healthy") || strings.Count(text, "\n")+1 > 24 {
		t.Errorf("the verdict should fit:\n%s", text)
	}
}

func TestSummaryLineWhileRunningAndWithFailures(t *testing.T) {
	m := sized(t, 24)
	if got := words(m); !strings.Contains(got, "DNS 0/24 lookups · medians: your DNS …, Cloudflare …, Google …") {
		t.Errorf("empty summary:\n%s", screen(m))
	}

	m = send(t, m,
		runner.LookupDone{Host: "mariadb.org", Result: dns.Result{Resolver: dns.ConfiguredResolver, Err: errors.New("x")}},
		lookup("mariadb.org", dns.Cloudflare, 10*ms),
		lookup("python.org", dns.Cloudflare, 20*ms),
		lookup("reddit.com", dns.Cloudflare, 900*ms),
	)
	if got := words(m); !strings.Contains(got, "your DNS failed, Cloudflare 20ms, Google …") {
		t.Errorf("want the failure and the median:\n%s", screen(m))
	}

	m = send(t, m, lookup("python.org", dns.ConfiguredResolver, 6*ms))
	if got := words(m); !strings.Contains(got, "your DNS 6ms (1 failed)") {
		t.Errorf("a median must not hide failures:\n%s", screen(m))
	}
}

func TestOnlyAQuitKeyIsAQuit(t *testing.T) {
	t.Run("the run's context ending is an interruption", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		input, keyboard := io.Pipe()
		t.Cleanup(func() { keyboard.Close() })
		done := make(chan error, 1)
		go func() {
			_, err := Run(ctx, "example.test", func(ctx context.Context, _ string, _ func(runner.Event)) (runner.Report, error) {
				cancel() // as a signal from outside would
				<-ctx.Done()
				return runner.Report{}, ctx.Err()
			}, tea.WithInput(input), tea.WithOutput(io.Discard), tea.WithoutSignalHandler(), tea.WithoutRenderer(), tea.WithWindowSize(100, 40))
			done <- err
		}()
		if err := wait(t, done); !errors.Is(err, context.Canceled) || errors.Is(err, ErrQuit) {
			t.Errorf("err = %v, want context.Canceled and not ErrQuit", err)
		}
	})

	for name, key := range map[string]string{"q": "q", "ctrl+c": "\x03"} {
		t.Run(name+" is a quit", func(t *testing.T) {
			started := make(chan struct{})
			keys, result, _ := headless(t, func(ctx context.Context, _ string, _ func(runner.Event)) (runner.Report, error) {
				close(started)
				<-ctx.Done()
				return runner.Report{}, ctx.Err()
			})
			<-started
			fmt.Fprint(keys, key)
			if err := wait(t, result); !errors.Is(err, ErrQuit) {
				t.Errorf("err = %v, want ErrQuit", err)
			}
		})
	}
}

func TestFooterIsSetApartFromTheVerdict(t *testing.T) {
	m, _ := update(t, sized(t, 40), doneMsg{report: finished(13)})

	lines := strings.Split(screen(m), "\n")
	if n := len(lines); n < 2 || !strings.HasPrefix(lines[n-1], "q quit") || strings.TrimSpace(lines[n-2]) != "" {
		t.Errorf("want a blank line above the footer:\n%s", screen(m))
	}
}
