package gomodule

import (
	"encoding/base64"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
)

const (
	moduleFileSuffix = "/go.mod"
	hashPrefix       = "h1:"
	hashBytes        = 32
	fieldsOfSum      = 3
	lineBreak        = "\n"
)

// Hashes are the two entries of one module version in go.sum: the hash of
// its whole content and that of its go.mod file. Either can be empty.
type Hashes struct {
	Content    string
	ModuleFile string
}

// compare returns the hashes only the next entry has, and whether one that
// both have is different.
func (h Hashes) compare(next Hashes) (gained Hashes, changed bool) {
	if h.Content == "" {
		gained.Content = next.Content
	}
	if h.ModuleFile == "" {
		gained.ModuleFile = next.ModuleFile
	}
	differs := func(old, next string) bool { return old != "" && next != "" && old != next }
	return gained, differs(h.Content, next.Content) || differs(h.ModuleFile, next.ModuleFile)
}

type checksums map[module.Version]Hashes

// parseChecksums accepts only what the go command writes, so that nothing in
// the file can be read in two ways.
func parseChecksums(data []byte) (checksums, error) {
	text, complete := strings.CutSuffix(string(data), lineBreak)
	if !complete {
		return nil, refuse("go.sum does not end with a line break")
	}
	sums := checksums{}
	for line := range strings.SplitSeq(text, lineBreak) {
		read, valid := readChecksum(line)
		if !valid {
			return nil, refuse("go.sum has a line that is not a checksum: %s", line)
		}
		subject := read.subject
		known := sums[subject]
		entry := &known.Content
		if read.ofModuleFile {
			entry = &known.ModuleFile
		}
		if *entry != "" {
			return nil, refuse("go.sum lists %s twice", strings.TrimSuffix(line, " "+read.hash))
		}
		*entry = read.hash
		sums[subject] = known
	}
	return sums, nil
}

// checksum is one line of go.sum.
type checksum struct {
	subject      module.Version
	ofModuleFile bool
	hash         string
}

func readChecksum(line string) (checksum, bool) {
	fields := strings.Split(line, " ")
	if len(fields) != fieldsOfSum {
		return checksum{}, false
	}
	version, ofModuleFile := strings.CutSuffix(fields[1], moduleFileSuffix)
	read := checksum{subject: module.Version{Path: fields[0], Version: version}, ofModuleFile: ofModuleFile, hash: fields[2]}
	return read, module.Check(read.subject.Path, read.subject.Version) == nil && validHash(read.hash)
}

// ModuleOfChecksum returns the path of the module that a line of go.sum is
// about. It reports false for a line that the go command does not write.
func ModuleOfChecksum(line string) (string, bool) {
	read, valid := readChecksum(line)
	return read.subject.Path, valid
}

func validHash(hash string) bool {
	encoded, known := strings.CutPrefix(hash, hashPrefix)
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	return known && err == nil && len(decoded) == hashBytes && base64.StdEncoding.EncodeToString(decoded) == encoded
}

func hasHash(moduleFile []byte, want string) bool {
	got, err := dirhash.Hash1([]string{moduleFileName}, openOnly(moduleFile))
	return err == nil && got == want
}
