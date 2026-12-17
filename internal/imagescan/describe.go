package imagescan

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const (
	legibleLength = 400
	hashSeparator = " sha256:"
	notLegible    = "~"
)

// describe keeps an old image whose distribution has no complete data:
// missing findings there can only make more look introduced.
func describe(platform string, old, current Scanned) advisory.Image {
	old.SystemUnsupported = old.SystemProblem != nil
	old.Settings, current.Settings = legibleSettings(old.Settings), legibleSettings(current.Settings)
	image := advisory.Image{Platform: platform, Old: old.Contents, New: current.Contents}
	if old.Files != nil && current.Files != nil {
		image.Programs = &advisory.Programs{Gone: rootfs.Gone(old.Files, current.Files), MissingAtStart: rootfs.MissingAtStart(old.Files, current.Files)}
		image.Files = compareFiles(old, current)
	}
	return image
}

// compareFiles returns nothing if the names of the files are not clear, so
// that the comparison counts as not known.
func compareFiles(old, current Scanned) *advisory.ChangedFiles {
	if !old.Files.IsClear() || !current.Files.IsClear() {
		return nil
	}
	changed, replaced := rootfs.CompareFiles(old.Files, current.Files, advisory.Moved(old.Packages, current.Packages))
	files := &advisory.ChangedFiles{Changed: []rootfs.FileChange{}, Total: len(changed), Replaced: replaced}
	for _, change := range changed[:min(len(changed), maxFiles)] {
		files.Changed = append(files.Changed, rootfs.FileChange{Path: legible(change.Path), How: change.How})
	}
	for _, name := range advisory.WithoutVersion(current.Packages) {
		if rootfs.SameFiles(old.Files, current.Files, name) {
			files.Kept = append(files.Kept, name)
		}
	}
	return files
}

// legibleSettings returns nothing if there are more settings than anyone
// could read, so that they count as not known.
func legibleSettings(settings []rootfs.Setting) []rootfs.Setting {
	if settings == nil || len(settings) > maxSettings {
		return nil
	}
	shown := []rootfs.Setting{}
	for _, setting := range settings {
		legibly := rootfs.Setting{Value: legible(setting.Value)}
		for _, name := range setting.Path {
			legibly.Path = append(legibly.Path, legible(name))
		}
		shown = append(shown, legibly)
	}
	return shown
}

// legible returns a text as it is if a result may hold it. Otherwise it is
// marked, quoted and cut, with the hash of the whole text. A text that starts
// with the mark is treated the same way, so that two different texts stay
// different.
func legible(text string) string {
	if text == "" || printable(text, maxNameLength) && !strings.HasPrefix(text, notLegible) {
		return text
	}
	sum := sha256.Sum256([]byte(text))
	quoted := strconv.QuoteToASCII(text)
	return notLegible + quoted[:min(len(quoted), legibleLength)] + hashSeparator + hex.EncodeToString(sum[:])
}
