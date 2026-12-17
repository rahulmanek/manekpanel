package version

import (
	"fmt"
	"runtime"
)

// Build-time metadata populated via -ldflags when compiling release binaries.
var (
	Version   = "1.0.0"
	Commit    = "dev"
	BuildDate = "unknown"
	Channel   = "stable"
	Repo      = "rahulmanek/manekpanel"
)

// Info describes the running build for CLI, API, and UI consumers.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	Channel   string `json:"channel"`
	Repo      string `json:"repo"`
	Arch      string `json:"arch"`
}

// Current returns normalized metadata about the current executable.
func Current() Info {
	v := Version
	if v == "" {
		v = "1.0.0"
	}
	c := Commit
	if c == "" {
		c = "dev"
	}
	return Info{
		Version:   v,
		Commit:    c,
		BuildDate: BuildDate,
		Channel:   Channel,
		Repo:      Repo,
		Arch:      fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
	}
}
