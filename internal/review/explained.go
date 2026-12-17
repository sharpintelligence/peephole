package review

import (
	"fmt"
	"strings"
)

// RebuildExplained stands in place of an answer when newer packages explain
// the new content of an image. The unknown part comes first, so that cutting
// the text cannot hide it.
const RebuildExplained = "what changed inside the newer packages is not known, nor whether the image lists its packages honestly; established is that every difference between the two images comes from newer packages of the same distribution release or is one that every build makes"

// NotAsked says which questions nobody answered because code explained the
// update, and what that does and does not establish. Each update has one entry.
func (v *Verdict) NotAsked() []string {
	if v == nil {
		return nil
	}
	var order []Finding
	questions := map[Finding][]string{}
	for _, finding := range v.Findings {
		if finding.Answer != Explained {
			continue
		}
		subject := Finding{Text: finding.Text, Detail: finding.Detail}
		if questions[subject] == nil {
			order = append(order, subject)
		}
		questions[subject] = append(questions[subject], string(finding.Question))
	}
	var notes []string
	for _, subject := range order {
		notes = append(notes, fmt.Sprintf("no reviewer was asked about %s: %s (%s)", strings.Join(questions[subject], " and "), subject.Text, subject.Detail))
	}
	return notes
}
