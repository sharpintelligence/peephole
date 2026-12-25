package store

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"testing/fstest"
)

// OpenLater opens a store as a later build does that has one more migration.
func OpenLater(ctx context.Context, databaseURL, script string) (*Store, error) {
	files := fstest.MapFS{}
	known, err := MigrationsFrom(1)
	if err != nil {
		return nil, err
	}
	for _, name := range known {
		path := "migrations/" + name
		content, err := fs.ReadFile(migrationFiles, path)
		if err != nil {
			return nil, err
		}
		files[path] = &fstest.MapFile{Data: content}
	}
	files[fmt.Sprintf("migrations/%04d_later.sql", len(known)+1)] = &fstest.MapFile{Data: []byte(script)}
	database, err := Open(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	database.migrations, err = loadMigrations(files)
	return database, err
}

// MigrationsFrom names the embedded migration files from the given number to
// the newest.
func MigrationsFrom(number int) ([]string, error) {
	paths, err := fs.Glob(migrationFiles, "migrations/*.sql")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(paths))
	for _, path := range paths[number-1:] {
		names = append(names, strings.TrimPrefix(path, "migrations/"))
	}
	return names, nil
}

// OpenEarlier opens a store as an earlier build does that has only the first
// migrations.
func OpenEarlier(ctx context.Context, databaseURL string, newest int) (*Store, error) {
	database, err := Open(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	database.migrations = database.migrations[:newest]
	return database, nil
}
