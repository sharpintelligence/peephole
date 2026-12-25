package gomodule

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
)

const (
	keyFile        = "key"
	keySeparator   = "+"
	lookupPrefix   = "/lookup/"
	otherHistory   = "a log that does not continue the one seen before"
	otherRecord    = "a record of another version than the one asked for"
	otherRecordHas = "record does not match lookup"
	unloggedProofs = "further records of another version are not logged"

	maxReportedRecords = 16
)

// ErrMisbehaving means that the checksum database signed something that
// cannot be true: a log that does not continue the one seen before, or a
// record of another version than the one asked for. The answer does not
// count, and the proof is logged.
var ErrMisbehaving = errors.New("the checksum database contradicts itself")

var errNotRemembered = errors.New("not remembered")

type fetcher func(ctx context.Context, address string, limit int) ([]byte, error)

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
	logger  *slog.Logger
	logs    []*verifiedLog
}

// verifiedLog is the log as one key sees it. Reported holds the proofs that
// are in the log of this process already. Another history is one proof: every
// lookup after the first finds it again, with a newer tree. A record of
// another version is a proof for each version asked for, up to a number that
// keeps a database that answers everything wrongly from filling the log.
type verifiedLog struct {
	key    string
	proofs *memory[string]

	mutex    sync.Mutex
	reported map[string]bool
	records  int
}

type report int

const (
	reportedBefore report = iota
	reportedNow
	reportedLast
	notReported
)

func (l *verifiedLog) reports(kind string, version module.Version) report {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	subject := kind
	if kind == otherRecord {
		subject += " " + version.String()
	}
	switch {
	case l.reported[subject]:
		return reportedBefore
	case kind != otherRecord:
		l.reported[subject] = true
		return reportedNow
	case l.records == maxReportedRecords:
		return notReported
	}
	l.reported[subject] = true
	l.records++
	if l.records == maxReportedRecords {
		return reportedLast
	}
	return reportedNow
}

// name is the key without its long last part, which can contain the separator
// too: it leaves the server and the hash of the key.
func (l *verifiedLog) name() string {
	server, rest, _ := strings.Cut(l.key, keySeparator)
	hash, _, _ := strings.Cut(rest, keySeparator)
	return server + keySeparator + hash
}

func newChecksumDatabase(fetch fetcher, address string, keys []string, heads LogHeads, logger *slog.Logger) *checksumDatabase {
	if heads == nil {
		heads = &heldHeads{heads: map[string][]byte{}}
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	database := &checksumDatabase{fetch: fetch, address: address, heads: heads, logger: logger}
	for _, key := range keys {
		database.logs = append(database.logs, &verifiedLog{key: key, proofs: newMemory[string](maxRememberedBytes), reported: map[string]bool{}})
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
	session := &checksumSession{verifiedLog: log, database: d, context: ctx, version: version}
	client := sumdb.NewClient(session)
	var found Hashes
	for suffix, hash := range map[string]*string{"": &found.Content, moduleFileSuffix: &found.ModuleFile} {
		lines, err := client.Lookup(version.Path, version.Version+suffix)
		if session.contradicted {
			proof := "the log has the proof"
			if session.unlogged {
				proof = "the log has the proof of earlier ones only"
			}
			return Hashes{}, fmt.Errorf("%w about %s: %s, and docs/configuration.md says what to do", ErrMisbehaving, version, proof)
		}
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
	version  module.Version
	missing  bool

	contradicted bool
	unlogged     bool
}

func (s *checksumSession) ReadRemote(path string) ([]byte, error) {
	content, err := s.database.fetch(s.context, s.database.address+path, maxResponseBytes)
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

// SecurityError receives the proof that the database contradicts itself: two
// signed trees of which one does not continue the other, or a signed record
// of another version. Whoever has it can show it to anyone, so it is logged
// in full: once for a log with another history, and once for each version
// that got a wrong record, until the log says that it stops.
func (s *checksumSession) SecurityError(proof string) {
	s.contradicted = true
	kind := otherHistory
	if strings.Contains(proof, otherRecordHas) {
		kind = otherRecord
	}
	reported := s.reports(kind, s.version)
	if reported == notReported {
		s.unlogged = true
	}
	if reported == reportedNow || reported == reportedLast {
		s.database.logger.ErrorContext(s.context, ErrMisbehaving.Error(), "verifier", s.name(), "database", s.database.address, "kind", kind, "version", s.version.String(), "proof", proof)
	}
	if reported == reportedLast {
		s.database.logger.ErrorContext(s.context, unloggedProofs, "verifier", s.name(), "database", s.database.address)
	}
}
