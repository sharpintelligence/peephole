package store

import (
	"testing"
	"testing/fstest"
)

func TestLoadMigrationsRefusesGaps(t *testing.T) {
	t.Parallel()

	file := &fstest.MapFile{Data: []byte("SELECT 1")}
	for name, files := range map[string]fstest.MapFS{
		"none":       {},
		"gap":        {"migrations/0001_a.sql": file, "migrations/0003_b.sql": file},
		"no number":  {"migrations/first.sql": file},
		"duplicate":  {"migrations/0001_a.sql": file, "migrations/0001_b.sql": file},
		"unreadable": {"migrations/0001_a.sql": {Mode: 0o755 | 1<<31}},
	} {
		if _, err := loadMigrations(files); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
