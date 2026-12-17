package store

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	zeroCharacter = "\x00"
	replacement   = "\uFFFD"
)

// encode writes JSON that Postgres accepts. A jsonb value cannot hold the
// zero character, which registries and diffs can contain.
func encode(value any) ([]byte, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var cleaned bytes.Buffer
	for rest := encoded; len(rest) > 0; {
		escape := bytes.IndexByte(rest, '\\')
		if escape < 0 {
			cleaned.Write(rest)
			break
		}
		cleaned.Write(rest[:escape])
		rest = rest[escape:]
		if after, found := bytes.CutPrefix(rest, []byte(`\u0000`)); found {
			cleaned.WriteString(replacement)
			rest = after
			continue
		}
		const escapedPair = 2
		cleaned.Write(rest[:escapedPair])
		rest = rest[escapedPair:]
	}
	return cleaned.Bytes(), nil
}

func clean(text string) string {
	return strings.ReplaceAll(text, zeroCharacter, replacement)
}

// withLists makes the lists that queries read elements of into empty lists
// instead of null, which Postgres cannot take apart.
func withLists(snapshot facts.Snapshot) facts.Snapshot {
	if snapshot.Updates == nil {
		snapshot.Updates = []facts.Update{}
	}
	return snapshot
}
