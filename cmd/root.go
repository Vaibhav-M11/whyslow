package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var plain bool

var rootCmd = &cobra.Command{
	Use:   "whyslow",
	Short: "Diagnose why your internet is slow, not just how fast it is",
	Long: "whyslow measures DNS resolution time and per-hop routing latency to\n" +
		"pinpoint whether slowness comes from DNS, a bad route, or a specific\n" +
		"hop, instead of just reporting a Mbps number.\n\n" +
		"Runs DNS timing and a hop-by-hop traceroute together and renders the\n" +
		"result live. Traceroute needs elevated privileges (Administrator on\n" +
		"Windows, root/setcap on Linux/macOS) for raw ICMP; if it isn't\n" +
		"elevated, whyslow skips that panel and reports DNS-only results.",
	RunE: func(cmd *cobra.Command, args []string) error {
		// TODO: run DNS + traceroute diagnostics (internal/diagnostic),
		// then render via internal/tui, or print a plain summary when
		// --plain is set.
		fmt.Println("whyslow: diagnostics not implemented yet")
		return nil
	},
}

func init() {
	rootCmd.Flags().BoolVar(&plain, "plain", false, "print a plain-text summary instead of the interactive TUI")
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
