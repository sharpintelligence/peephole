package imagescan

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const (
	legibleLength = 400
	hashSeparator = " sha256:"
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

func compareFiles(old, current Scanned) *advisory.ChangedFiles {
	changed, replaced := rootfs.CompareFiles(old.Files, current.Files, advisory.Moved(old.Packages, current.Packages))
	files := &advisory.ChangedFiles{Changed: []rootfs.FileChange{}, Total: len(changed), Replaced: replaced}
	for _, change := range changed[:min(len(changed), maxFiles)] {
		files.Changed = append(files.Changed, rootfs.FileChange{Path: legible(change.Path), How: change.How})
	}
	return files
}

// legibleSettings returns nothing if there are more settings than anyone
// could read, so that they count as not known.
func legibleSettings(settings map[string]string) map[string]string {
	if settings == nil || len(settings) > maxSettings {
		return nil
	}
	shown := map[string]string{}
	for name, value := range settings {
		shown[legible(name)] = legible(value)
	}
	return shown
}

// legible returns a text as it is if a result may hold it. Otherwise it is
// quoted and cut, with the hash of the whole text, so that two different
// texts stay different and none looks like an ordinary path.
func legible(text string) string {
	if printable(text, maxNameLength) {
		return text
	}
	sum := sha256.Sum256([]byte(text))
	quoted := strconv.QuoteToASCII(text)
	return quoted[:min(len(quoted), legibleLength)] + hashSeparator + hex.EncodeToString(sum[:])
}
