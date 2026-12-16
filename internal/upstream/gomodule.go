package upstream

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	goSumFields    = 3
	goModuleSuffix = "/go.mod"
	retracted      = "retracted by its author"
)

var (
	retractBlock  = regexp.MustCompile(`(?ms)^retract\s*\((.*?)^\)`)
	retractSingle = regexp.MustCompile(`(?m)^retract\s+([^(\s].*)$`)
	retractRange  = regexp.MustCompile(`\[\s*(v[^\s,\]]+)\s*,\s*(v[^\s,\]]+)\s*\]|(v\d\S*)`)
)

func isMissing(err error) bool {
	return errors.Is(err, errMissing) || errors.Is(err, github.ErrNotFound)
}

func (r *Resolver) goModule(ctx context.Context, update facts.Update) (facts.Release, error) {
	module := escapeModule(update.Package)
	base := r.endpoints.GoProxy + "/" + module
	release := facts.Release{Source: base + "/@v/" + escapeModule(update.NewVersion) + ".info"}
	var info struct {
		Time time.Time `json:"Time"`
	}
	if err := r.fetchJSON(ctx, release.Source, &info); err != nil {
		return release, err
	}
	if !info.Time.IsZero() {
		release.ClaimedAt = &info.Time
	}
	_, record, err := r.fetch(ctx, http.MethodGet, r.endpoints.GoSum+"/lookup/"+module+"@"+escapeModule(update.NewVersion), nil)
	if err != nil {
		return release, err
	}
	release.Content = compareGoSum(update, string(record))
	release.Withdrawn, err = r.retraction(ctx, base, update.NewVersion)
	if err != nil {
		return release, err
	}
	release.SupersededBy, err = r.goReplacement(ctx, base, update.NewVersion, info.Time)
	return release, err
}

func escapeModule(text string) string {
	var escaped strings.Builder
	for _, character := range text {
		if unicode.IsUpper(character) {
			escaped.WriteByte('!')
			character = unicode.ToLower(character)
		}
		escaped.WriteRune(character)
	}
	return strings.ReplaceAll(strings.ReplaceAll(escaped.String(), "?", "%3F"), "#", "%23")
}

func compareGoSum(update facts.Update, record string) facts.ContentState {
	if len(update.Hashes) == 0 {
		return facts.ContentUnverified
	}
	published := map[string]string{}
	for text := range strings.SplitSeq(record, "\n") {
		fields := strings.Fields(text)
		if len(fields) != goSumFields || fields[0] != update.Package {
			continue
		}
		switch fields[1] {
		case update.NewVersion:
			published["module"] = fields[2]
		case update.NewVersion + goModuleSuffix:
			published["go.mod"] = fields[2]
		}
	}
	for _, hash := range update.Hashes {
		known, found := published[hash.Label]
		if !found {
			return facts.ContentUnverified
		}
		if known != hash.Value {
			return facts.ContentDiffers
		}
	}
	return facts.ContentMatches
}

func (r *Resolver) retraction(ctx context.Context, base, current string) (string, error) {
	var latest struct {
		Version string `json:"Version"`
	}
	err := r.fetchJSON(ctx, base+"/@latest", &latest)
	if isMissing(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	_, definition, err := r.fetch(ctx, http.MethodGet, base+"/@v/"+escapeModule(latest.Version)+".mod", nil)
	if err != nil {
		return "", err
	}
	if retracts(string(definition), current) {
		return retracted, nil
	}
	return "", nil
}

func retracts(definition, current string) bool {
	var directives []string
	for _, block := range retractBlock.FindAllStringSubmatch(definition, -1) {
		directives = append(directives, strings.Split(block[1], "\n")...)
	}
	for _, single := range retractSingle.FindAllStringSubmatch(definition, -1) {
		directives = append(directives, single[1])
	}
	target, valid := version.Parse(current)
	for _, directive := range directives {
		directive, _, _ = strings.Cut(directive, "//")
		match := retractRange.FindStringSubmatch(directive)
		if match == nil {
			continue
		}
		if match[3] != "" {
			if match[3] == current {
				return true
			}
			continue
		}
		low, lowValid := version.Parse(match[1])
		high, highValid := version.Parse(match[2])
		if valid && lowValid && highValid && target.Compare(low) >= 0 && target.Compare(high) <= 0 {
			return true
		}
	}
	return false
}

func (r *Resolver) goReplacement(ctx context.Context, base, current string, published time.Time) (string, error) {
	_, list, err := r.fetch(ctx, http.MethodGet, base+"/@v/list", nil)
	if err != nil {
		return "", err
	}
	var newer []candidate
	for name := range strings.FieldsSeq(string(list)) {
		newer = append(newer, candidate{version: name, at: published})
	}
	newest := replacement(current, published, newer)
	if newest == "" {
		return "", nil
	}
	var info struct {
		Time time.Time `json:"Time"`
	}
	if err := r.fetchJSON(ctx, base+"/@v/"+escapeModule(newest)+".info", &info); err != nil {
		return "", err
	}
	return replacement(current, published, []candidate{{version: newest, at: info.Time}}), nil
}
