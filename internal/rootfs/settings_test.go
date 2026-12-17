package rootfs_test

import (
	"maps"
	"testing"

	"github.com/sharpintelligence/peephole/internal/rootfs"
)

func TestSettings(t *testing.T) {
	t.Parallel()

	got := rootfs.Settings([]byte(`{
		"os": "linux", "created": "2026-01-01T00:00:00Z", "variant": "", "history": [{"created_by": "x"}], "rootfs": {"type": "layers"}, "container_config": {"User": "a"},
		"config": {
			"User": "nonroot", "Cmd": null, "Entrypoint": [], "Volumes": {}, "Tty": false, "OpenStdin": true,
			"Healthcheck": { "Test": ["CMD", "true"],  "Interval": 30000000000 },
			"Env": ["PATH=/bin", "EMPTY=", "BARE", "PATH=/usr/bin"],
			"Labels": {"a.b": "1", "none": ""},
			"user": "root"
		}}`))
	want := map[string]string{
		"os": `"linux"`, "created": `"2026-01-01T00:00:00Z"`, "config.User": `"nonroot"`, "config.OpenStdin": "true",
		"config.Healthcheck": `{"Test":["CMD","true"],"Interval":30000000000}`, "config.Env.PATH": `"/bin"`, "config.Env.PATH (2)": `"/usr/bin"`,
		"config.Env.EMPTY": `""`, "config.Env.BARE": "unset", "config.Labels.a.b": `"1"`, "config.Labels.none": `""`, "config.user": `"root"`,
	}
	if !maps.Equal(got, want) {
		t.Errorf("settings = %v\nwant %v", got, want)
	}
}

func TestSettingsThatCannotBeRead(t *testing.T) {
	t.Parallel()

	for _, text := range []string{
		"", "null", "[]", `{"config": []}`, `{"config": {"Env": "PATH=/"}}`, `{"config": {"Labels": ["a"]}}`,
		`{"config": {"User": "a", "User": "b"}}`, `{"config": {"Healthcheck": {"Test": 1, "Test": 2}}}`,
	} {
		if got := rootfs.Settings([]byte(text)); got != nil {
			t.Errorf("%s: %v", text, got)
		}
	}
	if got := rootfs.Settings([]byte(`{}`)); got == nil || len(got) != 0 {
		t.Errorf("an empty configuration is known: %v", got)
	}
}
