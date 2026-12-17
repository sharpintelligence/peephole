package store

import (
	"context"
	"fmt"
	"io/fs"
	"testing/fstest"
)

// OpenLater opens a store as a later build does that has one more migration.
func OpenLater(ctx context.Context, databaseURL, script string) (*Store, error) {
	files := fstest.MapFS{}
	known, err := fs.Glob(migrationFiles, "migrations/*.sql")
	if err != nil {
		return nil, err
	}
	for _, name := range known {
		content, err := fs.ReadFile(migrationFiles, name)
		if err != nil {
			return nil, err
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	files[fmt.Sprintf("migrations/%04d_later.sql", len(known)+1)] = &fstest.MapFile{Data: []byte(script)}
	database, err := Open(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	database.migrations, err = loadMigrations(files)
	return database, err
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
