package change

import (
	"regexp"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const hashOption = "--hash=sha256:"

var requirementLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)((?:\[[^\]]*\])?)\s*==\s*([^\s;]+)\s*((?:;.*)?)$`)

// parseRequirements reads a pip requirements file. It cannot tell which
// packages were asked for, so all of them count as direct.
func parseRequirements(content []byte) lock {
	result := newLock(facts.PyPI)
	joined := strings.ReplaceAll(strings.ReplaceAll(string(content), "\r\n", "\n"), "\\\n", " ")
	for statement := range strings.SplitSeq(joined, "\n") {
		if comment := strings.Index(" "+statement, " #"); comment >= 0 {
			statement = statement[:comment]
		}
		statement = strings.TrimSpace(statement)
		if statement == "" {
			continue
		}
		pinned, options, _ := strings.Cut(statement, " --")
		match := requirementLine.FindStringSubmatch(strings.TrimSpace(pinned))
		hashes, valid := requirementHashes(options)
		if match == nil || !valid {
			result.problem("%s", statement)
			continue
		}
		name, slot := normalizePython(match[1]), match[1]+match[2]+match[4]
		result.roots[slot] = root{name: name}
		result.packages = append(result.packages, lockedPackage{name: name, version: match[3], slot: slot, hashes: hashes})
	}
	return result
}

func requirementHashes(options string) ([]facts.Hash, bool) {
	var hashes []facts.Hash
	if options == "" {
		return nil, true
	}
	for _, option := range strings.Fields("--" + options) {
		digest, isHash := strings.CutPrefix(option, hashOption)
		if !isHash || !hexHash.MatchString(digest) {
			return nil, false
		}
		hashes = append(hashes, facts.Hash{Value: digest})
	}
	return hashes, true
}
