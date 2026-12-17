package rootfs_test

import (
	"maps"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/rootfs"
)

func TestSettings(t *testing.T) {
	t.Parallel()

	got := map[string]string{}
	for _, setting := range rootfs.Settings([]byte(`{
		"os": "linux", "variant": "", "history": [{"created_by": "x"}], "rootfs": {"type": "layers"}, "container_config": {"User": "a"}, "config.User": "app",
		"config": {
			"User": "nonroot", "Cmd": null, "OpenStdin": true, "Healthcheck": { "Test": ["CMD", "true"],  "Interval": 30000000000 },
			"Env": ["PATH=/bin", "EMPTY=", "BARE", "PATH=/usr/bin"], "Env.PATH": "/sbin",
			"Labels": {"a.b": "1", "none": ""}, "Labels.a.b": "2",
			"user": "root"
		}}`)) {
		got[strings.Join(setting.Path, "|")] = setting.Value
	}
	want := map[string]string{
		"os": `"linux"`, "variant": `""`, "config.User": `"app"`, "config|User": `"nonroot"`, "config|Cmd": "null", "config|OpenStdin": "true",
		"config|Healthcheck": `{"Test":["CMD","true"],"Interval":30000000000}`, "config|Env|PATH": `"/bin"`, "config|Env|PATH|2": `"/usr/bin"`, "config|Env.PATH": `"/sbin"`,
		"config|Env|EMPTY": `""`, "config|Env|BARE": "unset", "config|Labels|a.b": `"1"`, "config|Labels|none": `""`, "config|Labels.a.b": `"2"`, "config|user": `"root"`,
	}
	if !maps.Equal(got, want) {
		t.Errorf("settings = %v\nwant %v", got, want)
	}
}

func TestSettingsThatCannotBeRead(t *testing.T) {
	t.Parallel()

	for _, text := range []string{
		"", "null", "[]", `{"config": []}`, `{"config": {"Env": "PATH=/"}}`, `{"config": {"Labels": ["a"]}}`,
		`{"config": {"User": "a", "User": "b"}}`, `{"config": {"Healthcheck": {"Test": 1, "Test": 2}}}`, `{"config": {}, "config": {}}`,
	} {
		if got := rootfs.Settings([]byte(text)); got != nil {
			t.Errorf("%s: %v", text, got)
		}
	}
	for _, text := range []string{`{}`, `{"config": null}`, `{"config": {"Env": null, "Labels": null}}`} {
		if got := rootfs.Settings([]byte(text)); got == nil || len(got) != 0 {
			t.Errorf("%s is known to say nothing: %v", text, got)
		}
	}
}
