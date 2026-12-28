package gomodule_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/sharpintelligence/peephole/internal/gomodule"
)

type savedFork struct {
	verifier string
	kind     string
	head     string
	evidence string
}

// savedHeads stands in for the database, which several processes share.
type savedHeads struct {
	heads    map[string][]byte
	forks    []savedFork
	conflict bool

	readFailure     error
	readForkFailure error
	saveForkFailure error
}

var savedAt = time.Date(2026, 1, 31, 10, 0, 0, 0, time.UTC)

func (s *savedHeads) LogHead(_ context.Context, verifier string) ([]byte, error) {
	return s.heads[verifier], s.readFailure
}

func (s *savedHeads) SaveLogHead(_ context.Context, verifier string, _, next []byte) (bool, error) {
	if s.conflict {
		s.conflict = false
		return false, nil
	}
	s.heads[verifier] = next
	return true, nil
}

func (s *savedHeads) fork(verifier, kind string) (savedFork, bool) {
	index := slices.IndexFunc(s.forks, func(fork savedFork) bool { return fork.verifier == verifier && fork.kind == kind })
	if index < 0 {
		return savedFork{}, false
	}
	return s.forks[index], true
}

func (s *savedHeads) LogFork(_ context.Context, verifier string) (kind, evidence string, seenAt time.Time, found bool, err error) {
	fork, found := s.fork(verifier, "proof")
	if !found {
		fork, found = s.fork(verifier, "marker")
	}
	return fork.kind, fork.evidence, savedAt, found, s.readForkFailure
}

func (s *savedHeads) SaveLogFork(_ context.Context, verifier, kind string, head []byte, evidence string) error {
	if s.saveForkFailure != nil {
		return s.saveForkFailure
	}
	if _, found := s.fork(verifier, kind); !found {
		s.forks = append(s.forks, savedFork{verifier, kind, string(head), evidence})
	}
	return nil
}

func (s *savedHeads) count(kind string) (saved int) {
	for _, fork := range s.forks {
		if fork.kind == kind {
			saved++
		}
	}
	return saved
}

// forkScene is a checksum database whose log had two records when its state
// was saved. Running is the process that saved it and downloaded that log.
type forkScene struct {
	world    *internet
	heads    *savedHeads
	log      bytes.Buffer
	original http.Handler
	running  *gomodule.Client
}

var (
	firstRecords = []string{"example.com/web v1.0.0", "example.com/web v1.2.3"}
	otherRecords = []string{"example.com/extra v1.0.0", "example.com/deep v0.1.0", "example.com/deep v0.2.0", "example.com/deep v0.3.0"}
)

const askedFor = "example.com/tool v1.3.0"

func newForkScene(t *testing.T) *forkScene {
	t.Helper()
	scene := &forkScene{world: newInternet(t, nil), heads: &savedHeads{heads: map[string][]byte{}}}
	scene.original = scene.world.database
	scene.running = scene.process()
	for _, version := range firstRecords {
		if _, err := scene.running.Hashes(t.Context(), parseVersion(version)); err != nil {
			t.Fatal(err)
		}
	}
	return scene
}

// process is a peephole that starts now, with nothing in its memory.
func (s *forkScene) process() *gomodule.Client {
	options := s.world.options()
	options.LogHeads, options.Logger = s.heads, slog.New(slog.NewJSONHandler(&s.log, nil))
	return gomodule.NewClient(options)
}

func (i *internet) grow(t *testing.T, versions ...string) {
	t.Helper()
	for _, version := range versions {
		answer := httptest.NewRecorder()
		i.lookup(t.Context(), answer, strings.Replace(version, " ", "@", 1))
		if answer.Code != http.StatusOK {
			t.Fatalf("%s: status %d", version, answer.Code)
		}
	}
}

func (i *internet) signedTree(t *testing.T) []byte {
	t.Helper()
	answer := httptest.NewRecorder()
	i.mutex.Lock()
	database := i.database
	i.mutex.Unlock()
	database.ServeHTTP(answer, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/latest", nil))
	return answer.Body.Bytes()
}

func (s *forkScene) rewrite(t *testing.T, versions ...string) {
	t.Helper()
	s.world.restartDatabase()
	s.world.grow(t, versions...)
}

func (s *forkScene) restore() {
	s.world.mutex.Lock()
	defer s.world.mutex.Unlock()
	s.world.database = s.original
	s.world.override = nil
}

func answers(content []byte, paths ...string) func(http.ResponseWriter, string) bool {
	return func(writer http.ResponseWriter, path string) bool {
		if !slices.Contains(paths, path) {
			return false
		}
		_, _ = writer.Write(content)
		return true
	}
}

func fails(status int, prefix string) func(http.ResponseWriter, string) bool {
	return func(writer http.ResponseWriter, path string) bool {
		if !strings.HasPrefix(path, prefix) {
			return false
		}
		writer.WriteHeader(status)
		return true
	}
}

func refuses(t *testing.T, client *gomodule.Client, version string) error {
	t.Helper()
	hashes, err := client.Hashes(t.Context(), parseVersion(version))
	if err == nil {
		t.Fatalf("%s is accepted: %v", version, hashes)
	}
	return err
}

// checkProof reads a proof as anyone who is shown it would, and has the
// library of the go command judge it.
func checkProof(t *testing.T, key, proof string) {
	t.Helper()
	verifier, err := note.NewVerifier(key)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, hasOld := strings.Cut(proof, "old database:\n\t")
	oldNote, rest, hasNew := strings.Cut(rest, "\nnew database:\n\t")
	newNote, rest, hasProof := strings.Cut(rest, "\nproof of misbehavior:\n\t")
	if !hasOld || !hasNew || !hasProof {
		t.Fatalf("the proof is not complete:\n%s", proof)
	}
	var trees []tlog.Tree
	for _, text := range []string{oldNote, newNote} {
		opened, err := note.Open([]byte(strings.ReplaceAll(text, "\n\t", "\n")), note.VerifierList(verifier))
		if err != nil {
			t.Fatalf("a tree is not signed: %v\n%s", err, text)
		}
		tree, err := tlog.ParseTree([]byte(opened.Text))
		if err != nil {
			t.Fatal(err)
		}
		trees = append(trees, tree)
	}
	var hashes []tlog.Hash
	for text := range strings.SplitSeq(rest, "\n\t") {
		hash, err := tlog.ParseHash(text)
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, hash)
	}
	if err := tlog.CheckTree(hashes[1:], trees[1].N, trees[1].Hash, trees[0].N, hashes[0]); err != nil || hashes[0] == trees[0].Hash {
		t.Errorf("nothing is proven: %v\n%s", err, proof)
	}
}

func (i *internet) keyOf(t *testing.T, verifier string) string {
	t.Helper()
	index := slices.IndexFunc(i.keys, func(key string) bool { return strings.HasPrefix(key, verifier+"+") })
	if index < 0 {
		t.Fatalf("no key is called %q", verifier)
	}
	return i.keys[index]
}

// TestRewrittenDatabase replaces the log by one with other records, signed
// with the same keys. The new log is longer, so no remembered proof shows
// the difference.
func TestRewrittenDatabase(t *testing.T) {
	t.Parallel()

	scene := newForkScene(t)
	world := scene.world
	saved := maps.Clone(scene.heads.heads)
	scene.rewrite(t, otherRecords...)
	var first []savedFork
	for _, grownBy := range []string{"", "example.com/helper v1.0.0"} {
		if grownBy != "" {
			world.grow(t, grownBy)
		}
		err := refuses(t, scene.running, askedFor)
		if !errors.Is(err, gomodule.ErrMisbehaving) || !strings.Contains(err.Error(), "example.com/tool@v1.3.0") || !strings.Contains(err.Error(), "docs/configuration.md") {
			t.Errorf("a log with another history: %v", err)
		}
		for name := range saved {
			if !strings.Contains(err.Error(), name+": ") {
				t.Errorf("the error does not name %s: %v", name, err)
			}
		}
		if first == nil {
			first = slices.Clone(scene.heads.forks)
		}
	}
	if len(first) != len(world.keys) || !slices.Equal(first, scene.heads.forks) {
		t.Errorf("saved %q at first and %q in the end", first, scene.heads.forks)
	}
	records := logged(t, &scene.log)
	if len(records) != len(world.keys) {
		t.Fatalf("%d records are logged for one log with another history that was seen twice with %d keys: %q", len(records), len(world.keys), records)
	}
	for _, record := range records {
		if record["level"] != "ERROR" || record["msg"] != gomodule.ErrMisbehaving.Error() || record["database"] != world.options().ChecksumDatabase || !strings.Contains(record["kind"], "does not continue") {
			t.Errorf("logged %q", record)
		}
		if !strings.Contains(record["proof"], "new database:\n\tgo.sum database tree\n\t5\n") {
			t.Errorf("the proof lacks the new tree:\n%s", record["proof"])
		}
		name := record["verifier"]
		checkProof(t, world.keyOf(t, name), record["proof"])
		if fork, _ := scene.heads.fork(name, "proof"); fork.evidence != record["proof"] || fork.head != string(saved[name]) {
			t.Errorf("saved %+v for %s", fork, name)
		}
	}
	if !maps.EqualFunc(scene.heads.heads, saved, bytes.Equal) {
		t.Error("the other history replaced the state that was saved")
	}
}

// TestRewrittenDatabaseAfterARestart has nothing in memory to compare with.
func TestRewrittenDatabaseAfterARestart(t *testing.T) {
	t.Parallel()

	scene := &forkScene{world: newInternet(t, nil), heads: &savedHeads{heads: map[string][]byte{}, conflict: true}}
	for _, version := range firstRecords {
		if _, err := scene.process().Hashes(t.Context(), parseVersion(version)); err != nil {
			t.Fatal(err)
		}
	}
	if len(scene.heads.heads) != len(scene.world.keys) {
		t.Errorf("%d heads are saved for %d keys", len(scene.heads.heads), len(scene.world.keys))
	}
	for name := range scene.heads.heads {
		if !strings.HasPrefix(name, databaseName+"+") || strings.Count(name, "+") != 1 {
			t.Errorf("the head is saved for %q", name)
		}
	}
	saved := maps.Clone(scene.heads.heads)
	scene.rewrite(t, otherRecords...)
	client := scene.process()
	for range 2 {
		if err := refuses(t, client, askedFor); !errors.Is(err, gomodule.ErrMisbehaving) {
			t.Errorf("a log with another history after a restart: %v", err)
		}
	}
	records := logged(t, &scene.log)
	if len(records) != len(saved) || scene.heads.count("proof") != len(saved) || scene.heads.count("marker") != 0 {
		t.Fatalf("logged %q, saved %q", records, scene.heads.forks)
	}
	for _, record := range records {
		name := record["verifier"]
		if fork, _ := scene.heads.fork(name, "proof"); record["level"] != "ERROR" || record["msg"] != gomodule.ErrMisbehaving.Error() || !strings.Contains(record["kind"], "does not continue") || fork.evidence != record["proof"] || fork.head != string(saved[name]) {
			t.Errorf("logged %q, saved %+v", record, fork)
		}
		checkProof(t, scene.world.keyOf(t, name), record["proof"])
	}
	if !maps.EqualFunc(scene.heads.heads, saved, bytes.Equal) {
		t.Error("the other history replaced the state that was saved")
	}
	scene.restore()
	scene.heads.forks = nil
	scene.heads.readFailure = errors.New("down")
	if _, err := scene.process().Hashes(t.Context(), parseVersion(firstRecords[0])); err == nil || !strings.Contains(err.Error(), "down") {
		t.Errorf("the state of the log could not be read: %v", err)
	}
}

func many(name string, count int) []string {
	versions := make([]string, count)
	for number := range versions {
		versions[number] = fmt.Sprintf("example.com/%s v1.%d.0", name, number)
	}
	return versions
}

// TestDerivedProofIsThatOfTheGoCommand compares what a process without the
// earlier log finds with what the go command's client says in one that has it.
func TestDerivedProofIsThatOfTheGoCommand(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		before, after []string
		partialGone   bool
	}{
		"one tile":                       {before: many("first", 2), after: many("other", 5)},
		"same size":                      {before: many("first", 3), after: many("other", 2)},
		"many tiles":                     {before: many("first", 300), after: many("other", 700)},
		"only full tiles are served now": {before: many("first", 200), after: many("other", 600), partialGone: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			world := newInternet(t, nil)
			world.sumLines = func(path, version string) ([]byte, error) {
				return fmt.Appendf(nil, "%s %s h1:a\n%s %s/go.mod h1:b\n", path, version, path, version), nil
			}
			scene := &forkScene{world: world, heads: &savedHeads{heads: map[string][]byte{}}}
			scene.rewrite(t, test.before...)
			long := scene.process()
			if _, err := long.Hashes(t.Context(), parseVersion(test.before[0])); err != nil {
				t.Fatal(err)
			}
			other := &forkScene{world: world, heads: &savedHeads{heads: maps.Clone(scene.heads.heads)}}
			scene.rewrite(t, test.after...)
			if test.partialGone {
				world.override = fails(http.StatusNotFound, "/sums/tile/8/0/000.p/")
			}
			for _, client := range []*gomodule.Client{long, other.process()} {
				if err := refuses(t, client, askedFor); !errors.Is(err, gomodule.ErrMisbehaving) {
					t.Fatal(err)
				}
			}
			if len(other.heads.forks) != len(world.keys) {
				t.Fatalf("derived %q", other.heads.forks)
			}
			for index, derived := range other.heads.forks {
				checkProof(t, world.keyOf(t, derived.verifier), derived.evidence)
				if len(test.after) >= len(test.before) && derived != scene.heads.forks[index] {
					t.Errorf("derived\n%s\nbut the go command says\n%s", derived.evidence, scene.heads.forks[index].evidence)
				}
			}
		})
	}
}

// TestProofHoldsWhateverTheDatabaseSaysNow starts a process after the proof
// was saved, when the database serves the first history again.
func TestProofHoldsWhateverTheDatabaseSaysNow(t *testing.T) {
	t.Parallel()

	scene := newForkScene(t)
	scene.rewrite(t, otherRecords...)
	if err := refuses(t, scene.process(), askedFor); !errors.Is(err, gomodule.ErrMisbehaving) {
		t.Error(err)
	}
	scene.restore()
	scene.log.Reset()
	before, client := scene.world.requests(), scene.process()
	for _, version := range []string{askedFor, firstRecords[0]} {
		if err := refuses(t, client, version); !errors.Is(err, gomodule.ErrMisbehaving) || !strings.Contains(err.Error(), "2026-01-31T10:00:00Z") || !strings.Contains(err.Error(), "checksum-log show") {
			t.Errorf("%s: %v", version, err)
		}
	}
	if asked := scene.world.requests() - before; asked != 0 {
		t.Errorf("%d requests although nothing the database says counts", asked)
	}
	records := logged(t, &scene.log)
	if len(records) != len(scene.world.keys) {
		t.Fatalf("logged %q", records)
	}
	for _, record := range records {
		if fork, _ := scene.heads.fork(record["verifier"], "proof"); record["level"] != "ERROR" || record["msg"] != gomodule.ErrMisbehaving.Error() || record["proof"] != fork.evidence || record["seen_at"] != "2026-01-31T10:00:00Z" {
			t.Errorf("logged %q", record)
		}
	}
	first, second := scene.heads.forks[0].verifier, scene.heads.forks[1].verifier
	delete(scene.heads.heads, first)
	scene.heads.forks = scene.heads.forks[1:]
	if err := refuses(t, scene.process(), askedFor); !errors.Is(err, gomodule.ErrMisbehaving) || !strings.Contains(err.Error(), second) || strings.Contains(err.Error(), first) {
		t.Errorf("one key is set aside: %v", err)
	}
	delete(scene.heads.heads, second)
	scene.heads.forks = nil
	if _, err := scene.process().Hashes(t.Context(), parseVersion(askedFor)); err != nil {
		t.Errorf("both keys are set aside: %v", err)
	}
	if len(scene.heads.heads) != len(scene.world.keys) {
		t.Errorf("%d states are saved after both were set aside", len(scene.heads.heads))
	}
}

func TestMarkerWithoutAProof(t *testing.T) {
	t.Parallel()

	const (
		savedTile = "/sums/tile/8/0/000.p/2"
		noTree    = "none that this key signed"
	)
	wrong := bytes.Repeat([]byte{1}, 2*tlog.HashSize)
	for name, test := range map[string]struct {
		tamper func(t *testing.T, scene *forkScene)
		served string
	}{
		"signed tree is smaller": {func(t *testing.T, scene *forkScene) {
			t.Helper()
			scene.rewrite(t, otherRecords[0])
			small := scene.world.signedTree(t)
			scene.world.grow(t, otherRecords[1:]...)
			scene.world.override = answers(small, "/sums/latest")
		}, "go.sum database tree\n1\n"},
		"tile has other content": {func(_ *testing.T, scene *forkScene) {
			scene.world.override = answers(wrong, savedTile)
		}, "go.sum database tree\n2\n"},
		"tile has another size": {func(_ *testing.T, scene *forkScene) {
			scene.world.override = answers(wrong[1:], savedTile)
		}, "go.sum database tree\n2\n"},
		"saved tree is in the served one": {func(t *testing.T, scene *forkScene) {
			t.Helper()
			scene.world.grow(t, otherRecords...)
			scene.world.override = answers(wrong, savedTile)
		}, "go.sum database tree\n6\n"},
		"nothing signed is served": {func(_ *testing.T, scene *forkScene) {
			scene.world.override = answers(append([]byte("\x1b[31mchosen by anyone"), wrong...), savedTile, "/sums/latest")
		}, noTree},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			scene := newForkScene(t)
			saved := maps.Clone(scene.heads.heads)
			test.tamper(t, scene)
			client := scene.process()
			for range 2 {
				if err := refuses(t, client, askedFor); !errors.Is(err, gomodule.ErrMisbehaving) || !strings.Contains(err.Error(), "docs/configuration.md") {
					t.Errorf("error = %v", err)
				}
			}
			records := logged(t, &scene.log)
			if len(records) != len(saved) || len(scene.heads.forks) != len(saved) {
				t.Fatalf("logged %q, saved %q", records, scene.heads.forks)
			}
			for index, fork := range scene.heads.forks {
				if fork.kind != "marker" || fork.head != string(saved[fork.verifier]) || !strings.Contains(fork.evidence, "saved state:\n"+fork.head) || !strings.Contains(fork.evidence, "served now:\n"+test.served) || strings.Contains(fork.evidence, "chosen by anyone") {
					t.Errorf("saved %+v", fork)
				}
				if record := records[index]; record["level"] != "ERROR" || record["msg"] != gomodule.ErrMisbehaving.Error() || !strings.Contains(record["kind"], "without a proof") || record["evidence"] != fork.evidence || record["verifier"] != fork.verifier {
					t.Errorf("logged %q", record)
				}
				_, served, _ := strings.Cut(fork.evidence, "served now:\n")
				if signatures := strings.Count(served, "— "); test.served != noTree && signatures != 1 {
					t.Errorf("%d signatures are kept of a tree that one key was asked about:\n%s", signatures, served)
				}
			}
			scene.restore()
			marked := slices.Clone(scene.heads.forks)
			scene.log.Reset()
			restarted := scene.process()
			for _, version := range []string{askedFor, firstRecords[0], "example.com/absent v1.0.0"} {
				if err := refuses(t, restarted, version); !errors.Is(err, gomodule.ErrMisbehaving) || errors.Is(err, gomodule.ErrMissing) || !strings.Contains(err.Error(), "2026-01-31T10:00:00Z") || !strings.Contains(err.Error(), "checksum-log show") {
					t.Errorf("%s with a marker: %v", version, err)
				}
			}
			records = logged(t, &scene.log)
			if len(records) != len(marked) {
				t.Fatalf("another process logged %q", records)
			}
			for index, record := range records {
				if record["level"] != "ERROR" || record["msg"] != gomodule.ErrMisbehaving.Error() || !strings.Contains(record["kind"], "without a proof") || record["evidence"] != marked[index].evidence || record["seen_at"] != "2026-01-31T10:00:00Z" {
					t.Errorf("another process logged %q", record)
				}
			}
			if !slices.Equal(scene.heads.forks, marked) {
				t.Errorf("the marker is now %q", scene.heads.forks)
			}
			clear(scene.heads.heads)
			scene.heads.forks = nil
			if _, err := scene.process().Hashes(t.Context(), parseVersion(askedFor)); err != nil {
				t.Errorf("both keys are set aside: %v", err)
			}
		})
	}
}

func TestProofFollowsAMarker(t *testing.T) {
	t.Parallel()

	scene := newForkScene(t)
	scene.rewrite(t, otherRecords[0])
	small := scene.world.signedTree(t)
	scene.world.grow(t, otherRecords[1:]...)
	client := scene.process()
	for _, override := range []func(http.ResponseWriter, string) bool{answers(small, "/sums/latest"), nil} {
		scene.world.override = override
		if err := refuses(t, client, askedFor); !errors.Is(err, gomodule.ErrMisbehaving) {
			t.Error(err)
		}
	}
	keys := len(scene.world.keys)
	if scene.heads.count("marker") != keys || scene.heads.count("proof") != keys {
		t.Errorf("saved %q", scene.heads.forks)
	}
	if records := logged(t, &scene.log); len(records) != 2*keys {
		t.Errorf("logged %q", records)
	}
}

// failsAt fails one request for a path, counted from 1.
func failsAt(path string, number int) func(http.ResponseWriter, string) bool {
	return func(writer http.ResponseWriter, asked string) bool {
		if asked != path {
			return false
		}
		number--
		if number == 0 {
			writer.WriteHeader(http.StatusServiceUnavailable)
		}
		return number == 0
	}
}

// TestFailureThatSaysNothingAboutTheLog must leave no record, and holds the
// update as before.
func TestFailureThatSaysNothingAboutTheLog(t *testing.T) {
	t.Parallel()

	forgedRecord := func(t *testing.T, scene *forkScene) []byte {
		t.Helper()
		answer := httptest.NewRecorder()
		scene.world.lookup(t.Context(), answer, strings.Replace(askedFor, " ", "@", 1))
		return bytes.Replace(answer.Body.Bytes(), []byte("h1:"), []byte("h1:forged"), 1)
	}
	rewritten := func(override func(http.ResponseWriter, string) bool) func(*testing.T, *forkScene) {
		return func(t *testing.T, scene *forkScene) {
			t.Helper()
			scene.rewrite(t, otherRecords...)
			scene.world.override = override
		}
	}
	const lookupPath = "/sums/lookup/example.com/tool@v1.3.0"
	for name, tamper := range map[string]func(t *testing.T, scene *forkScene){
		"tiles fail":                         rewritten(fails(http.StatusBadGateway, "/sums/tile/")),
		"tiles are missing":                  rewritten(fails(http.StatusNotFound, "/sums/tile/")),
		"signed tree fails":                  rewritten(fails(http.StatusBadGateway, "/sums/latest")),
		"signed tree is missing":             rewritten(fails(http.StatusNotFound, "/sums/latest")),
		"saved tile fails when asked again":  rewritten(failsAt("/sums/tile/8/0/000.p/2", 2)),
		"served tile fails":                  rewritten(failsAt("/sums/tile/8/0/000.p/4", 1)),
		"served tile fails when asked again": rewritten(failsAt("/sums/tile/8/0/000.p/4", 2)),
		"rewritten log is too short for the saved tile": func(t *testing.T, scene *forkScene) {
			t.Helper()
			scene.rewrite(t, otherRecords[0])
			scene.world.override = fails(http.StatusNotFound, "/sums/tile/")
		},
		"record is not in the log": func(t *testing.T, scene *forkScene) {
			t.Helper()
			scene.world.override = answers(forgedRecord(t, scene), lookupPath)
		},
		"record is not in the log and the signed tree lags": func(t *testing.T, scene *forkScene) {
			t.Helper()
			forged := forgedRecord(t, scene)
			lagging := newInternet(t, nil)
			scene.world.override = func(writer http.ResponseWriter, path string) bool {
				return answers(forged, lookupPath)(writer, path) || answers(lagging.signedTree(t), "/sums/latest")(writer, path)
			}
		},
		"nothing is saved yet": func(t *testing.T, scene *forkScene) {
			t.Helper()
			clear(scene.heads.heads)
			scene.world.override = answers([]byte("nonsense"), lookupPath)
		},
		"saved state is of other keys": func(t *testing.T, scene *forkScene) {
			t.Helper()
			other := newForkScene(t)
			for name := range scene.heads.heads {
				for _, head := range other.heads.heads {
					scene.heads.heads[name] = head
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			scene := newForkScene(t)
			scene.world.keys = scene.world.keys[:1]
			tamper(t, scene)
			if err := refuses(t, scene.process(), askedFor); errors.Is(err, gomodule.ErrMisbehaving) || errors.Is(err, gomodule.ErrMissing) {
				t.Errorf("error = %v", err)
			}
			if records := logged(t, &scene.log); len(records) != 0 || len(scene.heads.forks) != 0 {
				t.Errorf("logged %q, saved %q", records, scene.heads.forks)
			}
		})
	}
}

// TestSignedTreeThatLags is an ordinary delay of the database.
func TestSignedTreeThatLags(t *testing.T) {
	t.Parallel()

	world := newInternet(t, nil)
	world.grow(t, firstRecords[0])
	small := world.signedTree(t)
	scene := &forkScene{world: world, heads: &savedHeads{heads: map[string][]byte{}}}
	world.override = answers(small, "/sums/latest")
	for _, version := range append([]string{askedFor}, firstRecords...) {
		if _, err := scene.process().Hashes(t.Context(), parseVersion(version)); err != nil {
			t.Errorf("%s: %v", version, err)
		}
	}
	if len(scene.heads.forks) != 0 || scene.log.Len() != 0 {
		t.Errorf("logged %s, saved %q", scene.log.String(), scene.heads.forks)
	}
}

func TestStoreThatFailsWithAFork(t *testing.T) {
	t.Parallel()

	down := errors.New("the store is down")
	scene := newForkScene(t)
	scene.heads.readForkFailure = down
	before := scene.world.requests()
	if err := refuses(t, scene.process(), askedFor); !errors.Is(err, down) || errors.Is(err, gomodule.ErrMisbehaving) || scene.world.requests() != before {
		t.Errorf("nobody knows whether a proof is saved: %v", err)
	}
	scene.heads.readForkFailure, scene.heads.saveForkFailure = nil, down
	scene.world.override = answers([]byte("nonsense"), "/sums/tile/8/0/000.p/2")
	misbehaves := func(name string, client *gomodule.Client) {
		t.Helper()
		scene.log.Reset()
		if err := refuses(t, client, askedFor); !errors.Is(err, gomodule.ErrMisbehaving) || !errors.Is(err, down) {
			t.Errorf("%s that cannot be saved: %v", name, err)
		}
		if records := logged(t, &scene.log); len(records) != len(scene.world.keys) {
			t.Errorf("%s that cannot be saved is logged as %q", name, records)
		}
	}
	misbehaves("a marker", scene.process())
	scene.world.override = nil
	scene.rewrite(t, otherRecords...)
	misbehaves("a derived proof", scene.process())
	misbehaves("a proof of the go command's client", scene.running)
}

// TestKeysThatFailDifferently has a saved state for the second key only, so
// the first one gets as far as asking about the version.
func TestKeysThatFailDifferently(t *testing.T) {
	t.Parallel()

	scene := newForkScene(t)
	name := func(key string) string { return strings.Join(strings.SplitN(key, "+", 3)[:2], "+") }
	first, second := name(scene.world.keys[0]), name(scene.world.keys[1])
	scene.world.override = fails(http.StatusNotFound, "/sums/lookup/example.com/tool@v1.3.0")
	missing := refuses(t, scene.process(), askedFor)
	if !errors.Is(missing, gomodule.ErrMissing) {
		t.Errorf("neither key has it: %v", missing)
	}
	delete(scene.heads.heads, first)
	scene.rewrite(t, otherRecords...)
	client := scene.process()
	err := refuses(t, client, askedFor)
	if !errors.Is(err, gomodule.ErrMisbehaving) || errors.Is(err, gomodule.ErrMissing) {
		t.Errorf("error = %v", err)
	}
	for _, part := range []string{first + ": ", "does not have example.com/tool@v1.3.0", second + ": "} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("%q is not in %v", part, err)
		}
	}
	project := newProject(t, "example.com/tool v1.2.0")
	if result, err := client.Analyze(t.Context(), project.change(project.settle(t, askedFor))); !errors.Is(err, gomodule.ErrMisbehaving) || len(result.Problems) != 0 {
		t.Errorf("problems = %q, error %v", result.Problems, err)
	}
}

// annotated adds a line to every tree, which readers of the format ignore.
type annotated struct {
	*sumdb.TestServer
	signer note.Signer
	line   string
}

func (a annotated) Signed(ctx context.Context) ([]byte, error) {
	signed, err := a.TestServer.Signed(ctx)
	if err != nil {
		return nil, err
	}
	text, _, _ := strings.Cut(string(signed), "\n\n")
	return note.Sign(&note.Note{Text: text + "\n" + a.line + "\n"}, a.signer)
}

// TestTreeThatNamesTheOtherKind has the signer put the words for a wrong
// record, of which nothing is saved, into a tree of another history.
func TestTreeThatNamesTheOtherKind(t *testing.T) {
	t.Parallel()

	scene := newForkScene(t)
	secret, key, err := note.GenerateKey(nil, databaseName)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(secret)
	if err != nil {
		t.Fatal(err)
	}
	scene.world.keys = []string{key}
	scene.world.start = func() http.Handler {
		return sumdb.NewServer(annotated{sumdb.NewTestServer(secret, scene.world.sumLines), signer, "go.sum database record does not match lookup!"})
	}
	scene.rewrite(t, firstRecords...)
	client := scene.process()
	if _, err := client.Hashes(t.Context(), parseVersion(firstRecords[0])); err != nil {
		t.Fatal(err)
	}
	scene.rewrite(t, otherRecords...)
	if err := refuses(t, client, askedFor); !errors.Is(err, gomodule.ErrMisbehaving) || scene.heads.count("proof") != 1 {
		t.Errorf("error = %v, saved %q", err, scene.heads.forks)
	}
}
