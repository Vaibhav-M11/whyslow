// Package tui shows a diagnosis live as it runs, using Bubble Tea. It depends
// only on the runner's events and Report; it does no measuring of its own.
package tui

import (
	"context"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"

	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/runner"
)

// eventMsg carries any of the runner's events into the program.
type eventMsg struct{ event runner.Event }

// doneMsg carries the runner's return values.
type doneMsg struct {
	report runner.Report
	err    error
}

type model struct {
	progress progress
	report   *runner.Report // nil until the run is done
	err      error          // set if the run failed
	spinner  spinner.Model

	width, height int // zero until the terminal reports them
	started       time.Time
	took          time.Duration // fixed once done

	stopping bool // the user asked to quit while the run was going
	cancel   context.CancelFunc
	now      func() time.Time
}

func newModel(target string, cancel context.CancelFunc, now func() time.Time) model {
	start := now()
	return model{
		progress: newProgress(target, dns.BenchmarkHosts, runner.Resolvers, start),
		spinner:  spinner.New(spinner.WithSpinner(spinner.MiniDot)),
		started:  start,
		cancel:   cancel,
		now:      now,
	}
}

// Init starts the spinner. Its ticks also redraw the elapsed times.
func (m model) Init() tea.Cmd {
	return m.spinner.Tick
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height

	case spinner.TickMsg:
		if m.report != nil {
			return m, nil // nothing left to animate
		}
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case eventMsg:
		if m.report == nil {
			m.progress.apply(msg.event, m.now())
		}

	case doneMsg:
		if msg.err != nil {
			m.err = msg.err
			return m, tea.Quit
		}
		report := msg.report
		m.report = &report
		m.progress.replaceWith(report)
		m.took = m.now().Sub(m.started)
		if m.stopping {
			return m, tea.Quit
		}

	case tea.KeyPressMsg:
		switch msg.String() {
		case "q", "esc", "ctrl+c":
			// A first press during the run cancels it and waits for it to
			// wind down; a second one does not wait.
			if m.report != nil || m.stopping {
				return m, tea.Quit
			}
			m.stopping = true
			m.cancel()
		}
	}
	return m, nil
}
