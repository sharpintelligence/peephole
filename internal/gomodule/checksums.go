package gomodule

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
)

const (
	keyFile             = "key"
	lookupPrefix        = "/lookup/"
	maxRememberedProofs = 20000
)

var errNotRemembered = errors.New("not remembered")

type fetcher func(ctx context.Context, address string) ([]byte, error)

// checksumDatabase looks up hashes in the public log. Each key verifies every
// answer on its own: the signature of the tree, that the hash is in it, and
// that the tree continues the last one seen since this process started.
type checksumDatabase struct {
	fetch   fetcher
	address string
	logs    []*verifiedLog
}

type verifiedLog struct {
	key    string
	mutex  sync.Mutex
	latest []byte
	proofs map[string][]byte
}

func newChecksumDatabase(fetch fetcher, address string, keys []string) *checksumDatabase {
	database := &checksumDatabase{fetch: fetch, address: address}
	for _, key := range keys {
		database.logs = append(database.logs, &verifiedLog{key: key, proofs: map[string][]byte{}})
	}
	return database
}

// Hashes returns what the checksum database says about a version.
func (c *Client) Hashes(ctx context.Context, version module.Version) (Hashes, error) {
	if c.MayBePrivate(version.Path) {
		return Hashes{}, fmt.Errorf("%w: %s", ErrPrivate, version.Path)
	}
	var agreed Hashes
	for _, log := range c.checksums.logs {
		found, err := c.checksums.lookup(ctx, log, version)
		if err != nil {
			return Hashes{}, err
		}
		if agreed != (Hashes{}) && agreed != found {
			return Hashes{}, fmt.Errorf("the checksum database gave two answers about %s", version)
		}
		agreed = found
	}
	if agreed.Content == "" || agreed.ModuleFile == "" {
		return Hashes{}, fmt.Errorf("the checksum database has no complete answer about %s", version)
	}
	return agreed, nil
}

func (d *checksumDatabase) lookup(ctx context.Context, log *verifiedLog, version module.Version) (Hashes, error) {
	session := &checksumSession{verifiedLog: log, database: d, context: ctx}
	client := sumdb.NewClient(session)
	var found Hashes
	for suffix, hash := range map[string]*string{"": &found.Content, moduleFileSuffix: &found.ModuleFile} {
		lines, err := client.Lookup(version.Path, version.Version+suffix)
		if session.missing {
			return Hashes{}, fmt.Errorf("%w: the checksum database does not have %s", ErrMissing, version)
		}
		if err != nil {
			return Hashes{}, fmt.Errorf("checksum database: %w", err)
		}
		for _, line := range lines {
			*hash = strings.TrimPrefix(line, version.Path+" "+version.Version+suffix+" ")
		}
	}
	return found, nil
}

// checksumSession serves one lookup. The client remembers failures for as
// long as it lives, so every lookup gets a new one.
type checksumSession struct {
	*verifiedLog
	database *checksumDatabase
	context  context.Context
	missing  bool
}

func (s *checksumSession) ReadRemote(path string) ([]byte, error) {
	content, err := s.database.fetch(s.context, s.database.address+path)
	if errors.Is(err, ErrMissing) && strings.HasPrefix(path, lookupPrefix) {
		s.missing = true
	}
	return content, err
}

func (s *checksumSession) ReadConfig(file string) ([]byte, error) {
	if file == keyFile {
		return []byte(s.key), nil
	}
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.latest, nil
}

func (s *checksumSession) WriteConfig(_ string, old, next []byte) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if !bytes.Equal(s.latest, old) {
		return sumdb.ErrWriteConflict
	}
	s.latest = next
	return nil
}

func (s *checksumSession) ReadCache(file string) ([]byte, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	content, found := s.proofs[file]
	if !found {
		return nil, errNotRemembered
	}
	return content, nil
}

func (s *checksumSession) WriteCache(file string, content []byte) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if len(s.proofs) >= maxRememberedProofs {
		clear(s.proofs)
	}
	s.proofs[file] = content
}

func (s *checksumSession) Log(string) {}

func (s *checksumSession) SecurityError(string) {}
