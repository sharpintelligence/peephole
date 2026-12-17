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
	keySeparator        = "+"
	lookupPrefix        = "/lookup/"
	maxRememberedProofs = 20000
)

var errNotRemembered = errors.New("not remembered")

type fetcher func(ctx context.Context, address string) ([]byte, error)

// LogHeads keeps the newest signed state of the checksum database for each
// key, so that a rewritten log is noticed also after a restart. Save reports
// false if the state is no longer the old one.
type LogHeads interface {
	LogHead(ctx context.Context, verifier string) ([]byte, error)
	SaveLogHead(ctx context.Context, verifier string, old, next []byte) (saved bool, err error)
}

// heldHeads keeps the states in memory only.
type heldHeads struct {
	mutex sync.Mutex
	heads map[string][]byte
}

func (h *heldHeads) LogHead(_ context.Context, verifier string) ([]byte, error) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	return h.heads[verifier], nil
}

func (h *heldHeads) SaveLogHead(_ context.Context, verifier string, old, next []byte) (bool, error) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if !bytes.Equal(h.heads[verifier], old) {
		return false, nil
	}
	h.heads[verifier] = next
	return true, nil
}

// checksumDatabase looks up hashes in the public log. Each key verifies every
// answer on its own: the signature of the tree, that the hash is in it, and
// that the tree continues the last one seen.
type checksumDatabase struct {
	fetch   fetcher
	address string
	heads   LogHeads
	logs    []*verifiedLog
}

type verifiedLog struct {
	key    string
	proofs *memory[string, []byte]
}

// name is the key without its long last part, which can contain the separator
// too: it leaves the server and the hash of the key.
func (l *verifiedLog) name() string {
	server, rest, _ := strings.Cut(l.key, keySeparator)
	hash, _, _ := strings.Cut(rest, keySeparator)
	return server + keySeparator + hash
}

func newChecksumDatabase(fetch fetcher, address string, keys []string, heads LogHeads) *checksumDatabase {
	if heads == nil {
		heads = &heldHeads{heads: map[string][]byte{}}
	}
	database := &checksumDatabase{fetch: fetch, address: address, heads: heads}
	for _, key := range keys {
		database.logs = append(database.logs, &verifiedLog{key: key, proofs: newMemory[string, []byte](maxRememberedProofs)})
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
	return s.database.heads.LogHead(s.context, s.name())
}

func (s *checksumSession) WriteConfig(_ string, old, next []byte) error {
	saved, err := s.database.heads.SaveLogHead(s.context, s.name(), old, next)
	if err == nil && !saved {
		return sumdb.ErrWriteConflict
	}
	return err
}

func (s *checksumSession) ReadCache(file string) ([]byte, error) {
	content, found := s.proofs.get(file)
	if !found {
		return nil, errNotRemembered
	}
	return content, nil
}

func (s *checksumSession) WriteCache(file string, content []byte) {
	s.proofs.put(file, content)
}

func (s *checksumSession) Log(string) {}

func (s *checksumSession) SecurityError(string) {}
