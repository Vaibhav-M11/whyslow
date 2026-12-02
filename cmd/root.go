package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/spf13/cobra"

	"whyslow/internal/runner"
)

type runFunc func(ctx context.Context, target string) (runner.Report, error)

func newRootCmd(run runFunc) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "whyslow [target]",
		Short: "Diagnose why your internet is slow, not just how fast it is",
		Long: "whyslow measures DNS lookup times and per-hop routing latency to pinpoint\n" +
			"whether slowness comes from DNS, a bad route, or a specific hop, instead of\n" +
			"just reporting a Mbps number.\n\n" +
			"It times lookups of a fixed set of hostnames through your DNS server and two\n" +
			"public resolvers, and traces the route to the target (default " + runner.DefaultTarget + "),\n" +
			"both at the same time. On Linux and macOS the trace needs root or CAP_NET_RAW;\n" +
			"without it whyslow skips the trace and says so, and diagnoses from DNS alone.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			target := runner.DefaultTarget
			if len(args) == 1 {
				target = args[0]
			}

			fmt.Fprintf(cmd.ErrOrStderr(), "Measuring DNS and tracing the route to %s...\n", target)
			report, err := run(cmd.Context(), target)
			if errors.Is(err, context.Canceled) {
				return errors.New("interrupted")
			}
			if err != nil {
				return err
			}
			return writeReport(cmd.OutOrStdout(), report)
		},
	}
	// Until the interactive view exists, both modes print the same text.
	cmd.Flags().Bool("plain", false, "print plain text instead of the interactive view (currently the only output)")
	return cmd
}

var rootCmd = newRootCmd(runner.New().Run)

func Execute() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := rootCmd.ExecuteContext(ctx)
	stop()
	if err != nil {
		os.Exit(1)
	}
}
