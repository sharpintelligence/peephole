package material

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	maxUnpackedBytes   = 1 << 30
	maxSearchedFile    = 1 << 20
	maxMentionFiles    = 60
	maxMentionsPerFile = 6
	maxMentionLine     = 300
	contextLines       = 3
	shortestName       = 4
	versionComponents  = 3
	searchCutNote      = "only the first files that mention the updates are included"
	unpackedTooLarge   = "the repository is too large to search completely"
)

type fileMentions struct {
	path   string
	strong bool
	lines  []review.Mention
}

type needles struct {
	strong []string
	weak   []string
}

func needlesFor(updates []facts.Update) needles {
	var wanted needles
	for _, update := range updates {
		if update.Indirect {
			continue
		}
		wanted.strong = append(wanted.strong, strings.ToLower(update.Package))
		if update.OldDigest != "" {
			wanted.strong = append(wanted.strong, strings.ToLower(update.OldDigest))
		}
		if name := update.Package[strings.LastIndexByte(update.Package, '/')+1:]; len(name) >= shortestName {
			wanted.weak = append(wanted.weak, strings.ToLower(name))
		}
		if old := strings.TrimPrefix(update.OldVersion, "v"); len(strings.Split(old, ".")) >= versionComponents {
			wanted.weak = append(wanted.weak, strings.ToLower(old))
		}
	}
	return wanted
}

func addMentions(material *review.Material, archive []byte, updates []facts.Update) error {
	unpacked, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	limited := &io.LimitedReader{R: unpacked, N: maxUnpackedBytes}
	files := tar.NewReader(limited)
	wanted := needlesFor(updates)
	var found []fileMentions
	for {
		header, err := files.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil && limited.N <= 0 {
			material.Unavailable = append(material.Unavailable, unpackedTooLarge)
			break
		}
		if err != nil {
			return err
		}
		_, path, _ := strings.Cut(header.Name, "/")
		if header.Typeflag != tar.TypeReg || header.Size > maxSearchedFile || policy.HoldsSecrets(path) {
			continue
		}
		content, err := io.ReadAll(files)
		if err != nil {
			return err
		}
		if mentions := search(path, content, wanted); len(mentions.lines) > 0 {
			found = append(found, mentions)
		}
	}
	slices.SortStableFunc(found, func(first, second fileMentions) int {
		if first.strong != second.strong {
			if first.strong {
				return -1
			}
			return 1
		}
		return strings.Compare(first.path, second.path)
	})
	if len(found) > maxMentionFiles {
		material.Unavailable = append(material.Unavailable, searchCutNote)
		found = found[:maxMentionFiles]
	}
	for _, file := range found {
		material.Mentions = append(material.Mentions, file.lines...)
	}
	return nil
}

func search(path string, content []byte, wanted needles) fileMentions {
	found := fileMentions{path: path}
	if bytes.IndexByte(content, 0) >= 0 || !utf8.Valid(content) {
		return found
	}
	lines := strings.Split(string(content), "\n")
	hits, next := 0, 0
	for index, line := range lines {
		lowered := strings.ToLower(line)
		strong := containsAny(lowered, wanted.strong)
		if !strong && !containsAny(lowered, wanted.weak) {
			continue
		}
		found.strong = found.strong || strong
		if hits++; hits > maxMentionsPerFile {
			continue
		}
		for shown := max(next, index-contextLines); shown <= min(len(lines)-1, index+contextLines); shown++ {
			found.lines = append(found.lines, review.Mention{Path: review.Visible(path), Line: shown + 1, Text: clip(review.Visible(strings.TrimSuffix(lines[shown], "\r")))})
			next = shown + 1
		}
	}
	return found
}

func containsAny(line string, names []string) bool {
	return slices.ContainsFunc(names, func(name string) bool { return strings.Contains(line, name) })
}

func clip(line string) string {
	if len(line) <= maxMentionLine {
		return line
	}
	return strings.ToValidUTF8(line[:maxMentionLine], "") + "…"
}
