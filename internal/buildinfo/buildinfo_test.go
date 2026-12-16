package buildinfo

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"testing"
)

func TestRead(t *testing.T) {
	t.Parallel()

	got := Read()
	if got.Version == "" {
		t.Error("Read().Version is empty")
	}
	if got.GoVersion == "" {
		t.Error("Read().GoVersion is empty")
	}
}

func TestReadFromBuildInfo(t *testing.T) {
	t.Parallel()

	vcsSettings := []debug.BuildSetting{
		{Key: "-trimpath", Value: "true"},
		{Key: "vcs.revision", Value: "embedded"},
		{Key: "vcs.time", Value: "2026-01-01T00:00:00Z"},
		{Key: "vcs.modified", Value: "true"},
	}
	tests := []struct {
		name  string
		link  linked
		build *debug.BuildInfo
		found bool
		want  Info
	}{
		{
			name: "no build info",
			link: linked{version: "dev"},
			want: Info{Version: "dev", GoVersion: runtime.Version()},
		},
		{
			name:  "nil build info",
			link:  linked{version: "dev"},
			found: true,
			want:  Info{Version: "dev", GoVersion: runtime.Version()},
		},
		{
			name:  "empty go version keeps the runtime version",
			link:  linked{version: "dev"},
			build: &debug.BuildInfo{},
			found: true,
			want:  Info{Version: "dev", GoVersion: runtime.Version()},
		},
		{
			name:  "embedded version control details",
			link:  linked{version: "dev"},
			build: &debug.BuildInfo{GoVersion: "go1.27", Settings: vcsSettings},
			found: true,
			want: Info{
				Version:    "dev",
				Commit:     "embedded",
				CommitTime: "2026-01-01T00:00:00Z",
				GoVersion:  "go1.27",
				Modified:   true,
			},
		},
		{
			name:  "linked details win over embedded ones",
			link:  linked{version: "v1.0.0", commit: "linked", commitTime: "2026-02-02T00:00:00Z"},
			build: &debug.BuildInfo{GoVersion: "go1.27", Settings: vcsSettings},
			found: true,
			want: Info{
				Version:    "v1.0.0",
				Commit:     "linked",
				CommitTime: "2026-02-02T00:00:00Z",
				GoVersion:  "go1.27",
				Modified:   true,
			},
		},
		{
			name: "unmodified checkout",
			link: linked{version: "dev"},
			build: &debug.BuildInfo{
				GoVersion: "go1.27",
				Settings:  []debug.BuildSetting{{Key: "vcs.modified", Value: "false"}},
			},
			found: true,
			want:  Info{Version: "dev", GoVersion: "go1.27"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := read(test.link, func() (*debug.BuildInfo, bool) { return test.build, test.found })
			if got != test.want {
				t.Errorf("read() = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestInfoString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		info Info
		want string
	}{
		{
			name: "version only",
			info: Info{Version: "dev", GoVersion: "go1.27"},
			want: "peephole dev (go1.27)",
		},
		{
			name: "full",
			info: Info{Version: "v1.0.0", Commit: "abc123", CommitTime: "2026-01-01T00:00:00Z", GoVersion: "go1.27"},
			want: "peephole v1.0.0 (commit abc123, 2026-01-01T00:00:00Z, go1.27)",
		},
		{
			name: "modified",
			info: Info{Version: "dev", Commit: "abc123", GoVersion: "go1.27", Modified: true},
			want: "peephole dev (commit abc123-dirty, go1.27)",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := test.info.String(); got != test.want {
				t.Errorf("String() = %q, want %q", got, test.want)
			}
		})
	}
}

func ExampleInfo_String() {
	info := Info{Version: "v0.1.0", Commit: "0123abc", CommitTime: "2026-01-02T03:04:05Z", GoVersion: "go1.27"}
	fmt.Println(info)
	// Output: peephole v0.1.0 (commit 0123abc, 2026-01-02T03:04:05Z, go1.27)
}
