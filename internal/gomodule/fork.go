package gomodule

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const (
	proofOfFork  = "proof"
	markerOfFork = "marker"

	unprovenHistory = "a saved state that the log no longer serves, without a proof"
	noServedTree    = "none that this key signed\n"
	markerMeaning   = "The hashes that the database served for the saved state do not belong to it. They are not signed, so this is not a proof."

	latestPath = "/latest"
	tileHeight = 8
)

var errNoProof = errors.New("the two trees do not prove another history")

// checkFork returns why a saved record holds every version, whatever the
// database says now. With a proof nothing the database says counts. A marker
// holds as well, but the database is still asked, because it can yet give the
// proof.
func (s *checksumSession) checkFork() (held error, proven bool, err error) {
	kind, evidence, seenAt, found, err := s.database.heads.LogFork(s.context, s.name())
	if err != nil {
		return nil, false, fmt.Errorf("checksum database: %w", err)
	}
	if !found {
		return nil, false, nil
	}
	since := seenAt.UTC().Format(time.RFC3339)
	if kind == proofOfFork {
		s.report(otherHistory, "proof", evidence, "seen_at", since)
		return s.misbehaves("a proof that its log has another history was saved on " + since + ", 'peephole checksum-log show' prints it"), true, nil
	}
	s.report(unprovenHistory, "evidence", evidence, "seen_at", since)
	return s.misbehaves("a marker that it did not serve the saved state was saved on " + since + ", 'peephole checksum-log show' prints it"), false, nil
}

func (s *checksumSession) saveFork(kind, evidence string, established error) error {
	if err := s.database.heads.SaveLogFork(s.context, s.name(), kind, s.head, evidence); err != nil {
		return fmt.Errorf("%w; it could not be saved: %w", established, err)
	}
	return established
}

// examine compares the saved state with what the database serves now, after a
// lookup failed although every request was answered. The client of a process
// that did not download the earlier log fails before it compares two signed
// trees, so nobody else would notice another history. If the database still
// serves the saved state, or does not answer, the lookup failed for a reason
// of its own.
func (s *checksumSession) examine(failed error) error {
	verifier, err := note.NewVerifier(s.key)
	if err != nil {
		return failed
	}
	known := note.VerifierList(verifier)
	saved, err := openTree(s.head, known)
	if err != nil {
		return failed
	}
	tiles := &servedTiles{fetch: s.fetch}
	hash, err := tlog.TreeHash(saved.N, tlog.TileHashReader(saved.Tree, tiles))
	if tiles.unanswered || err == nil && hash == saved.Hash {
		return failed
	}
	latest, err := s.fetch(latestPath)
	if err != nil {
		return failed
	}
	proof, err := proveFork(s.head, latest, known, tiles)
	if tiles.unanswered {
		return failed
	}
	if err == nil {
		s.report(otherHistory, "proof", proof)
		return s.saveFork(proofOfFork, proof, s.misbehaves(proofIsLogged))
	}
	marker := describeMarker(s.head, latest, known)
	s.report(unprovenHistory, "evidence", marker)
	return s.saveFork(markerOfFork, marker, s.misbehaves("it no longer serves the state that was saved"))
}

// proveFork returns the proof that two signed trees belong to different
// histories, with the words of the go command. It relies on nothing but the
// two signatures and the hashes it checks against the served tree.
func proveFork(savedHead, servedHead []byte, known note.Verifiers, tiles tlog.TileReader) (string, error) {
	saved, err := openTree(savedHead, known)
	if err != nil {
		return "", err
	}
	served, err := openTree(servedHead, known)
	if err != nil {
		return "", err
	}
	if served.N < saved.N {
		return "", errNoProof
	}
	hashes := tlog.TileHashReader(served.Tree, tiles)
	hash, err := tlog.TreeHash(saved.N, hashes)
	if err != nil {
		return "", err
	}
	if hash == saved.Hash {
		return "", errNoProof
	}
	steps, err := tlog.ProveTree(served.N, saved.N, hashes)
	if err != nil {
		return "", err
	}
	if err := tlog.CheckTree(steps, served.N, served.Hash, saved.N, hash); err != nil {
		return "", err
	}
	var text strings.Builder
	_, _ = fmt.Fprintf(&text, "SECURITY ERROR\ngo.sum database server misbehavior detected!\n\nold database:\n\t%s\nnew database:\n\t%s\nproof of misbehavior:\n\t%v",
		indented(savedHead), indented(servedHead), hash)
	for _, step := range steps {
		_, _ = fmt.Fprintf(&text, "\n\t%v", step)
	}
	return text.String(), nil
}

func indented(signed []byte) string {
	return strings.ReplaceAll(string(signed), "\n", "\n\t")
}

// describeMarker leaves out everything the key did not sign, because anyone
// between peephole and the database could have chosen it.
func describeMarker(savedHead, servedHead []byte, known note.Verifiers) string {
	served := noServedTree
	if tree, err := openTree(servedHead, known); err == nil {
		served = tree.verified
	}
	return fmt.Sprintf("saved state:\n%s\nsigned tree served now:\n%s\n%s\n", savedHead, served, markerMeaning)
}

// signedTree is a tree with the text that was signed and the signatures that
// were verified, without any other.
type signedTree struct {
	tlog.Tree
	verified string
}

func openTree(signed []byte, known note.Verifiers) (signedTree, error) {
	opened, err := note.Open(signed, known)
	if err != nil {
		return signedTree{}, err
	}
	tree, err := tlog.ParseTree([]byte(opened.Text))
	if err != nil {
		return signedTree{}, err
	}
	var verified strings.Builder
	verified.WriteString(opened.Text + "\n")
	for _, signature := range opened.Sigs {
		verified.WriteString("— " + signature.Name + " " + signature.Base64 + "\n")
	}
	return signedTree{Tree: tree, verified: verified.String()}, nil
}

// servedTiles reads every tile from the database and remembers none, because
// what this process remembers can belong to the other history.
type servedTiles struct {
	fetch      func(path string) ([]byte, error)
	unanswered bool
}

func (*servedTiles) Height() int { return tileHeight }

func (t *servedTiles) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	contents := make([][]byte, len(tiles))
	for index, tile := range tiles {
		content, err := t.read(tile)
		if err != nil {
			t.unanswered = true
			return nil, err
		}
		contents[index] = content
	}
	return contents, nil
}

// read asks for the full tile if the database no longer has the partial one.
func (t *servedTiles) read(tile tlog.Tile) ([]byte, error) {
	content, err := t.fetch("/" + tile.Path())
	full := tile
	full.W = 1 << tile.H
	if err == nil || tile == full {
		return content, err
	}
	content, err = t.fetch("/" + full.Path())
	if err != nil || len(content) != full.W*tlog.HashSize {
		return content, err
	}
	return content[:tile.W*tlog.HashSize], nil
}

func (*servedTiles) SaveTiles([]tlog.Tile, [][]byte) {}

func isPartialTile(path string) bool {
	tile, err := tlog.ParseTilePath(strings.TrimPrefix(path, "/"))
	return err == nil && tile.W < 1<<tile.H
}
