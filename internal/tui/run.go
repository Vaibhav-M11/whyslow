package tui

import (
	"context"
	"errors"
	"fmt"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/Vaibhav-M11/whyslow/internal/runner"
)

// ErrQuit reports that the user chose to leave before the run finished. It is
// not a failure.
var ErrQuit = errors.New("quit before the run finished")

// RunFunc performs a diagnosis, reporting progress; Runner.Run is one.
type RunFunc = func(ctx context.Context, target string, onEvent func(runner.Event)) (runner.Report, error)

// Run shows the diagnosis of target live and returns its Report once the user
// leaves the view. If the user pressed a quit key before the run finished, it
// returns ErrQuit. An interruption from outside, such as a signal or ctx
// ending, is reported as context.Canceled.
func Run(ctx context.Context, target string, run RunFunc, opts ...tea.ProgramOption) (runner.Report, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	program := tea.NewProgram(newModel(target, cancel, time.Now), opts...)

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		// Send blocks until the program is running and does nothing once it
		// has stopped, even if it never managed to start.
		report, err := run(ctx, target, func(e runner.Event) { program.Send(eventMsg{e}) })
		program.Send(doneMsg{report, err})
	}()

	final, programErr := program.Run()
	cancel()
	m, _ := final.(model)

	// Wait for the measuring to wind down, unless the user pressed quit a
	// second time rather than wait for the probe in flight.
	forced := m.stopping && m.report == nil && m.err == nil
	if !forced {
		<-finished
	}

	switch {
	case m.report != nil:
		return *m.report, nil
	case programErr != nil && !errors.Is(programErr, tea.ErrInterrupted):
		return runner.Report{}, fmt.Errorf("interactive view (try --plain): %w", programErr)
	case m.stopping: // set only by a quit key
		return runner.Report{}, ErrQuit
	case m.err != nil:
		return runner.Report{}, m.err
	}
	return runner.Report{}, context.Canceled
}
