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
		fields := strings.Split(line, " ")
		if len(fields) != fieldsOfSum {
			return nil, refuse("go.sum has a line that is not a checksum: %s", line)
		}
		version, ofModuleFile := strings.CutSuffix(fields[1], moduleFileSuffix)
		subject, hash := module.Version{Path: fields[0], Version: version}, fields[2]
		if module.Check(subject.Path, subject.Version) != nil || !validHash(hash) {
			return nil, refuse("go.sum has a line that is not a checksum: %s", line)
		}
		known := sums[subject]
		entry := &known.Content
		if ofModuleFile {
			entry = &known.ModuleFile
		}
		if *entry != "" {
			return nil, refuse("go.sum lists %s %s twice", fields[0], fields[1])
		}
		*entry = hash
		sums[subject] = known
	}
	return sums, nil
}

func validHash(hash string) bool {
	encoded, known := strings.CutPrefix(hash, hashPrefix)
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	return known && err == nil && len(decoded) == hashBytes && base64.StdEncoding.EncodeToString(decoded) == encoded
}

func hashModuleFile(content []byte) (string, error) {
	return dirhash.Hash1([]string{moduleFileName}, openOnly(content))
}
