package buildinfo

import "runtime"

// These values are injected at build time. Version commands never invoke Git.
var (
	version   = "dev"
	commit    = "unknown"
	buildTime = "unknown"
	dirty     = "unknown"
)

type BuildInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"build_time"`
	Dirty     string `json:"dirty"`
	GoVersion string `json:"go_version"`
	Platform  string `json:"platform"`
}

func CurrentBuildInfo() BuildInfo {
	return BuildInfo{
		Version: version, Commit: commit, BuildTime: buildTime, Dirty: dirty,
		GoVersion: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH,
	}
}
