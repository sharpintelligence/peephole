package material

import (
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/review"
)

const newHosts = "ATTENTION: the new lines have addresses at hosts that no old or unchanged line of the diff has, so find out what each is there for: "

var hostInText = regexp.MustCompile(`(?i)\b(?:https?|ssh|git|oci|ftp)(?:\+[a-z]+)?://(?:[^\s/"'<>@]*@)?([a-z0-9.-]+)`)

// hostsAdded names the hosts that a change brings. A lock file that suddenly
// loads from another place has one.
func hostsAdded(diff []review.FileDiff) []string {
	known, added := map[string]bool{}, map[string]bool{}
	for _, file := range diff {
		for line := range strings.Lines(file.Patch) {
			hosts := known
			if strings.HasPrefix(line, "+") {
				hosts = added
			}
			for _, match := range hostInText.FindAllStringSubmatch(line, -1) {
				hosts[strings.ToLower(match[1])] = true
			}
		}
	}
	var found []string
	for host := range added {
		if !known[host] {
			found = append(found, host)
		}
	}
	slices.Sort(found)
	return found
}
