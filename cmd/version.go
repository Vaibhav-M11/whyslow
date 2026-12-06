package cmd

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// version describes this build, from the information Go records in the binary.
func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return fmt.Sprintf("unknown (%s/%s)", runtime.GOOS, runtime.GOARCH)
	}
	return formatVersion(info)
}

// formatVersion gives the module version, such as v0.1.0 for an installed
// release. Builds of other revisions carry a version Go derives from Git. If
// it has none, as with go run, the commit is shown when it is known.
func formatVersion(info *debug.BuildInfo) string {
	v := info.Main.Version
	if v == "" || v == "(devel)" {
		v = "devel"
		var revision, modified string
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				revision = s.Value
			case "vcs.modified":
				modified = s.Value
			}
		}
		if revision != "" {
			v += " " + revision[:min(len(revision), 7)]
			if modified == "true" {
				v += "+dirty"
			}
		}
	}
	return fmt.Sprintf("%s (%s, %s/%s)", v, info.GoVersion, runtime.GOOS, runtime.GOARCH)
}
