package review

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// RebuildExplained stands in place of an answer when newer packages explain
// the new content of an image. The unknown part comes first, so that cutting
// the text cannot hide it.
const RebuildExplained = "not known is what changed inside the newer or added packages, whether the image lists its packages honestly, and whether extended attributes such as capabilities changed; established is that the distribution release is the same and every other difference is on a fixed list of harmless ones"

// RebuildIdentical stands there when nothing differs between the two images.
const RebuildIdentical = "not known is whether extended attributes such as capabilities changed, and what differs on platforms that are not scanned; established is that no file, program, package or setting differs between the old and the new image"

// NotAsked says which questions nobody answered because code explained the
// update, and what that does and does not establish. Packages that are new in
// an image are named before.
func (v *Verdict) NotAsked() []string {
	if v == nil {
		return nil
	}
	type explanation struct{ text, detail string }
	var order []explanation
	questions, added := map[explanation][]string{}, map[explanation][]string{}
	for _, finding := range v.Findings {
		if finding.Answer != Explained {
			continue
		}
		subject := explanation{finding.Text, finding.Detail}
		if questions[subject] == nil {
			order = append(order, subject)
		}
		questions[subject] = append(questions[subject], string(finding.Question))
		added[subject] = finding.Added
	}
	var notes []string
	for _, subject := range order {
		if names := added[subject]; len(names) > 0 {
			notes = append(notes, fmt.Sprintf("%d packages were added to the image (%s): %s", len(names), subject.detail, strings.Join(names, ", ")))
		}
		notes = append(notes, fmt.Sprintf("no reviewer was asked about %s: %s (%s)", strings.Join(questions[subject], " and "), subject.text, subject.detail))
	}
	return notes
}

// EndedComparisons names the images whose comparison is not any more what the
// verdict rests on, because it was made again with another result or is
// judged by other rules.
func (v *Verdict) EndedComparisons(report *facts.AdvisoryReport) []string {
	if v == nil {
		return nil
	}
	var current []string
	if report != nil {
		for _, scan := range report.Updates {
			current = append(current, scan.RebuildBasis())
		}
	}
	var ended []string
	for _, finding := range v.Findings {
		rests := finding.Basis != "" || finding.Answer == Explained
		if rests && (finding.Basis == "" || !slices.Contains(current, finding.Basis)) && !slices.Contains(ended, finding.Detail) {
			ended = append(ended, finding.Detail)
		}
	}
	return ended
}

// JudgedUnread reports whether the verdict answers the question about a change
// that code could not judge as a whole.
func (v *Verdict) JudgedUnread() bool {
	return v != nil && v.Report != nil && v.Report.Answers[UnreadChanges].Reply == UnreadChanges.AllowsMerge() && v.Report.Answers[UnreadChanges].checked()
}
