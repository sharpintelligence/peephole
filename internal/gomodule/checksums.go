package gomodule

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
)

const (
	keyFile        = "key"
	keySeparator   = "+"
	lookupPrefix   = "/lookup/"
	otherHistory   = "a log that does not continue the one seen before"
	otherRecord    = "a record of another version than the one asked for"
	otherRecordIs  = "SECURITY ERROR\ngo.sum database record does not match lookup!\n"
	unloggedProofs = "further records of another version are not logged"
	proofIsLogged  = "the log has the proof"

	maxReportedRecords = 16
)

// ErrMisbehaving means that the checksum database signed something that
// cannot be true, a log that does not continue the one seen before or a
// record of another version than the one asked for, or that it no longer
// serves the state it signed before. The answer does not count, and what
// shows it is logged.
var ErrMisbehaving = errors.New("the checksum database contradicts itself")

var errNotRemembered = errors.New("not remembered")

type fetcher func(ctx context.Context, address string, limit int) ([]byte, error)

// LogHeads keeps the newest signed state of the checksum database for each
// key, so that a rewritten log is noticed also after a restart. SaveLogHead
// reports false if the state is no longer the old one. SaveLogFork keeps the
// first record of each kind, "proof" or "marker", with the state that was
// saved at that moment. LogFork returns the proof, or the marker if there is
// no proof.
type LogHeads interface {
	LogHead(ctx context.Context, verifier string) ([]byte, error)
	SaveLogHead(ctx context.Context, verifier string, old, next []byte) (saved bool, err error)
	LogFork(ctx context.Context, verifier string) (kind, evidence string, seenAt time.Time, found bool, err error)
	SaveLogFork(ctx context.Context, verifier, kind string, head []byte, evidence string) error
}

// heldHeads keeps the states and records in memory only.
type heldHeads struct {
	mutex sync.Mutex
	heads map[string][]byte
	forks map[string]heldFork
}

type heldFork struct {
	kind     string
	evidence string
	seenAt   time.Time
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

func (h *heldHeads) LogFork(_ context.Context, verifier string) (kind, evidence string, seenAt time.Time, found bool, err error) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	fork, found := h.forks[verifier]
	return fork.kind, fork.evidence, fork.seenAt, found, nil
}

func (h *heldHeads) SaveLogFork(_ context.Context, verifier, kind string, _ []byte, evidence string) error {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if fork, found := h.forks[verifier]; !found || fork.kind != proofOfFork && kind == proofOfFork {
		h.forks[verifier] = heldFork{kind: kind, evidence: evidence, seenAt: time.Now()}
	}
	return nil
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
		heads = &heldHeads{heads: map[string][]byte{}, forks: map[string]heldFork{}}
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

// Hashes returns what the checksum database says about a version. Every key is
// asked, also after one has failed, and the error names each that failed. It is
// ErrMissing only if no key failed in another way.
func (c *Client) Hashes(ctx context.Context, version module.Version) (Hashes, error) {
	if c.MayBePrivate(version.Path) {
		return Hashes{}, fmt.Errorf("%w: %s", ErrPrivate, version.Path)
	}
	var agreed Hashes
	var failures []keyFailure
	for _, log := range c.checksums.logs {
		found, err := c.checksums.lookup(ctx, log, version)
		if err == nil && agreed != (Hashes{}) && agreed != found {
			err = fmt.Errorf("the checksum database gave two answers about %s", version)
		}
		if err != nil {
			failures = append(failures, keyFailure{log.name(), err})
			continue
		}
		agreed = found
	}
	if len(failures) > 0 {
		return Hashes{}, joined(failures)
	}
	if agreed.Content == "" || agreed.ModuleFile == "" {
		return Hashes{}, fmt.Errorf("the checksum database has no complete answer about %s", version)
	}
	return agreed, nil
}

type keyFailure struct {
	key string
	err error
}

func (f keyFailure) isMissing() bool { return errors.Is(f.err, ErrMissing) }

// joined keeps ErrMissing only if every failure is one, because callers take
// it for an answer.
func joined(failures []keyFailure) error {
	known := slices.IndexFunc(failures, func(failure keyFailure) bool { return !failure.isMissing() })
	if known < 0 {
		return failures[0].err
	}
	var all error
	for _, failure := range failures {
		named := fmt.Errorf("%s: %w", failure.key, failure.err)
		if failure.isMissing() {
			named = errors.New(named.Error())
		}
		if all == nil {
			all = named
		} else {
			all = fmt.Errorf("%w; %w", all, named)
		}
	}
	return all
}

func (d *checksumDatabase) lookup(ctx context.Context, log *verifiedLog, version module.Version) (Hashes, error) {
	session := &checksumSession{verifiedLog: log, database: d, context: ctx, version: version}
	held, proven, err := session.checkFork()
	if err != nil {
		return Hashes{}, err
	}
	if proven {
		return Hashes{}, held
	}
	found, err := session.lookup()
	if held != nil && !errors.Is(err, ErrMisbehaving) {
		return Hashes{}, held
	}
	return found, err
}

// checksumSession serves one lookup. The client remembers failures for as
// long as it lives, so every lookup gets a new one.
type checksumSession struct {
	*verifiedLog
	database *checksumDatabase
	context  context.Context
	version  module.Version
	missing  bool

	head         []byte
	unanswered   atomic.Bool
	contradicted bool
	unlogged     bool
	proof        string
}

func (s *checksumSession) lookup() (Hashes, error) {
	found, err := s.ask()
	switch {
	case s.contradicted:
		return Hashes{}, s.contradiction()
	case s.missing:
		return Hashes{}, fmt.Errorf("%w: the checksum database does not have %s", ErrMissing, s.version)
	case err == nil:
		return found, nil
	}
	err = fmt.Errorf("checksum database: %w", err)
	if s.unanswered.Load() || len(s.head) == 0 {
		return Hashes{}, err
	}
	return Hashes{}, s.examine(err)
}

func (s *checksumSession) ask() (Hashes, error) {
	client := sumdb.NewClient(s)
	var found Hashes
	for suffix, hash := range map[string]*string{"": &found.Content, moduleFileSuffix: &found.ModuleFile} {
		lines, err := client.Lookup(s.version.Path, s.version.Version+suffix)
		if err != nil {
			return Hashes{}, err
		}
		for _, line := range lines {
			*hash = strings.TrimPrefix(line, s.version.Path+" "+s.version.Version+suffix+" ")
		}
	}
	return found, nil
}

func (s *checksumSession) misbehaves(why string) error {
	return fmt.Errorf("%w about %s: %s, and docs/configuration.md says what to do", ErrMisbehaving, s.version, why)
}

func (s *checksumSession) contradiction() error {
	switch {
	case s.proof != "":
		return s.saveFork(proofOfFork, s.proof, s.misbehaves(proofIsLogged))
	case s.unlogged:
		return s.misbehaves("the log has the proof of earlier ones only")
	default:
		return s.misbehaves(proofIsLogged)
	}
}

func (s *checksumSession) fetch(path string) ([]byte, error) {
	return s.database.fetch(s.context, s.database.address+path, maxResponseBytes)
}

// ReadRemote notes if a request failed. A partial tile does not count: it is
// gone once the tile is full, and the client then asks for the full one.
func (s *checksumSession) ReadRemote(path string) ([]byte, error) {
	content, err := s.fetch(path)
	if errors.Is(err, ErrMissing) && strings.HasPrefix(path, lookupPrefix) {
		s.missing = true
	}
	if err != nil && !isPartialTile(path) {
		s.unanswered.Store(true)
	}
	return content, err
}

func (s *checksumSession) ReadConfig(file string) ([]byte, error) {
	if file == keyFile {
		return []byte(s.key), nil
	}
	head, err := s.database.heads.LogHead(s.context, s.name())
	s.head = head
	return head, err
}

func (s *checksumSession) WriteConfig(_ string, old, next []byte) error {
	saved, err := s.database.heads.SaveLogHead(s.context, s.name(), old, next)
	if err == nil && !saved {
		return sumdb.ErrWriteConflict
	}
	if err == nil {
		s.head = next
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
	if !strings.HasPrefix(proof, otherRecordIs) {
		s.proof = proof
		s.report(otherHistory, "proof", proof)
		return
	}
	reported := s.report(otherRecord, "proof", proof)
	s.unlogged = reported == notReported
	if reported == reportedLast {
		s.database.logger.ErrorContext(s.context, unloggedProofs, "verifier", s.name(), "database", s.database.address)
	}
}

func (s *checksumSession) report(kind string, details ...any) report {
	reported := s.reports(kind, s.version)
	if reported == reportedNow || reported == reportedLast {
		about := []any{"verifier", s.name(), "database", s.database.address, "kind", kind, "version", s.version.String()}
		s.database.logger.ErrorContext(s.context, ErrMisbehaving.Error(), append(about, details...)...)
	}
	return reported
}
