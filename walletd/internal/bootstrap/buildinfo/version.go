package buildinfo

import "runtime"

// Builds may override these defaults using linker flags. Version commands never invoke Git.
var (
	version   = "0.1.1"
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
