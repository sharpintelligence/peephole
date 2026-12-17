package store

import (
	"errors"
	"testing"
	"testing/fstest"
)

func TestLoadMigrationsRefusesGaps(t *testing.T) {
	t.Parallel()

	file := &fstest.MapFile{Data: []byte("CREATE TABLE a (id integer)")}
	if migrations, err := loadMigrations(fstest.MapFS{"migrations/0001_a.sql": file, "migrations/0002_b.sql": file}); err != nil || len(migrations) != 2 || migrations[1].name != "0002_b.sql" {
		t.Errorf("migrations = %+v, %v", migrations, err)
	}
	for name, files := range map[string]fstest.MapFS{
		"none":       {},
		"zero":       {"migrations/zero_a.sql": file},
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

func TestLoadMigrationsRefusesPlaceholders(t *testing.T) {
	t.Parallel()

	real := &fstest.MapFile{Data: []byte("CREATE TABLE a (id integer)")}
	for name, files := range map[string]fstest.MapFS{
		"reserved name":      {"migrations/0001_a.sql": real, "migrations/0002_reserved.sql": real},
		"empty file":         {"migrations/0001_a.sql": {}},
		"only whitespace":    {"migrations/0001_a.sql": {Data: []byte(" \n\t")}},
		"only comments":      {"migrations/0001_a.sql": {Data: []byte("-- reserved\n/* later\nmaybe */\n")}},
		"select one":         {"migrations/0001_a.sql": {Data: []byte("-- reserved\nSELECT 1;\n")}},
		"select one spaced":  {"migrations/0001_a.sql": {Data: []byte("select   1; /* x */ ; SELECT\n1")}},
		"comment hides real": {"migrations/0001_a.sql": {Data: []byte("SELECT 1; -- CREATE TABLE a (id integer);")}},
	} {
		if _, err := loadMigrations(files); !errors.Is(err, ErrPlaceholderMigration) {
			t.Errorf("%s: error = %v, want ErrPlaceholderMigration", name, err)
		}
	}
	for name, script := range map[string]string{
		"statement after comment": "-- first\nCREATE TABLE a (id integer);",
		"select of something":     "SELECT 2",
		"select one then more":    "SELECT 1; CREATE TABLE a (id integer)",
	} {
		if _, err := loadMigrations(fstest.MapFS{"migrations/0001_a.sql": {Data: []byte(script)}}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEmbeddedMigrationsLoad(t *testing.T) {
	t.Parallel()

	migrations, err := loadMigrations(migrationFiles)
	if err != nil || len(migrations) == 0 {
		t.Fatalf("%d migrations, %v", len(migrations), err)
	}
}

func TestChecksumIgnoresLineEndings(t *testing.T) {
	t.Parallel()

	load := func(script string) []byte {
		migrations, err := loadMigrations(fstest.MapFS{"migrations/0001_a.sql": {Data: []byte(script)}})
		if err != nil {
			t.Fatal(err)
		}
		return migrations[0].sum
	}
	if unix, windows := load("CREATE TABLE a (\n id integer\n)\n"), load("CREATE TABLE a (\r\n id integer\r\n)\r\n"); string(unix) != string(windows) {
		t.Errorf("checksums differ: %x %x", unix, windows)
	}
}

func TestLoadMigrationsChecksumsTheFile(t *testing.T) {
	t.Parallel()

	load := func(script string) []byte {
		migrations, err := loadMigrations(fstest.MapFS{"migrations/0001_a.sql": {Data: []byte(script)}})
		if err != nil {
			t.Fatal(err)
		}
		return migrations[0].sum
	}
	if first, again, other := load("SELECT 2"), load("SELECT 2"), load("SELECT 3"); string(first) != string(again) || string(first) == string(other) || len(first) != 32 {
		t.Errorf("checksums %x %x %x", first, again, other)
	}
}
