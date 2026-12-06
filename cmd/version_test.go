package cmd

import (
	"context"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/Vaibhav-M11/whyslow/internal/runner"
)

func TestFormatVersion(t *testing.T) {
	platform := runtime.GOOS + "/" + runtime.GOARCH
	setting := func(k, v string) debug.BuildSetting { return debug.BuildSetting{Key: k, Value: v} }

	cases := []struct {
		name string
		info debug.BuildInfo
		want string
	}{
		{
			name: "an installed release",
			info: debug.BuildInfo{GoVersion: "go1.27.4", Main: debug.Module{Version: "v0.1.0"}},
			want: "v0.1.0 (go1.27.4, " + platform + ")",
		},
		{
			name: "a version Go derived from Git",
			info: debug.BuildInfo{GoVersion: "go1.27.4", Main: debug.Module{Version: "v0.1.1-0.20261206104117-b210013fe735+dirty"}},
			want: "v0.1.1-0.20261206104117-b210013fe735+dirty (go1.27.4, " + platform + ")",
		},
		{
			name: "no version, commit known",
			info: debug.BuildInfo{GoVersion: "go1.27.4", Main: debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{setting("vcs.revision", "b210013fe735557e41ab442b3f7178d0a3e288b0"), setting("vcs.modified", "false")}},
			want: "devel b210013 (go1.27.4, " + platform + ")",
		},
		{
			name: "no version, uncommitted changes",
			info: debug.BuildInfo{GoVersion: "go1.27.4", Main: debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{setting("vcs.revision", "b210013fe735"), setting("vcs.modified", "true")}},
			want: "devel b210013+dirty (go1.27.4, " + platform + ")",
		},
		{
			name: "no version and no commit, as with go run",
			info: debug.BuildInfo{GoVersion: "go1.27.4", Main: debug.Module{Version: "(devel)"}},
			want: "devel (go1.27.4, " + platform + ")",
		},
		{
			name: "a short revision is not cut",
			info: debug.BuildInfo{GoVersion: "go1.27.4", Settings: []debug.BuildSetting{setting("vcs.revision", "abc")}},
			want: "devel abc (go1.27.4, " + platform + ")",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatVersion(&tc.info); got != tc.want {
				t.Errorf("formatVersion = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestVersionFlag(t *testing.T) {
	ran := false
	run := func(context.Context, string, func(runner.Event)) (runner.Report, error) {
		ran = true
		return healthyReport(), nil
	}

	for _, flag := range []string{"--version", "-v"} {
		t.Run(flag, func(t *testing.T) {
			fakeTerminal(t, healthyReport(), nil)
			ran = false

			out, errOut, err := execute(t, run, flag)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(out, "whyslow version ") || !strings.Contains(out, runtime.GOOS+"/"+runtime.GOARCH) {
				t.Errorf("stdout = %q, want \"whyslow version ...\" with the platform", out)
			}
			if errOut != "" {
				t.Errorf("stderr = %q, want nothing", errOut)
			}
			if ran {
				t.Error("the diagnosis ran although only the version was asked for")
			}
		})
	}
}

func TestVersionAppearsInHelp(t *testing.T) {
	out, _, err := execute(t, healthyRun, "--help")
	if err != nil || !strings.Contains(out, "--version") {
		t.Errorf("--help does not list --version (err %v):\n%s", err, out)
	}
}
