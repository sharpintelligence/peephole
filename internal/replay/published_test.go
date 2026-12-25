package replay_test

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
)

const (
	officialCase  = "clean-official-image-dated-by-its-registry"
	publisherCase = "young-image-dated-by-the-registry-of-a-publisher"
)

func TestADateOfDockerHubNeedsThePinnedDigest(t *testing.T) {
	t.Parallel()

	const other = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	for _, name := range []string{officialCase, publisherCase} {
		served := func(t *testing.T, replacement string) (string, error) {
			t.Helper()
			directory := copyCase(t, name)
			path := filepath.Join(directory, replay.CaseName)
			text := string(readFile(t, path))
			_, rest, _ := strings.Cut(text, "    serves: ")
			line, _, _ := strings.Cut(rest, "\n")
			edit(t, path, "    serves: "+line+"\n", replacement)
			loaded, err := replay.Load(t.Context(), directory)
			if err != nil {
				return directory, err
			}
			_, err = replay.Rehearse(t.Context(), loaded, syntheticPolicy(t))
			return directory, err
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := served(t, ""); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), "is only for an image of Docker Hub that serves the pinned digest") {
				t.Errorf("without a digest it serves: %v", err)
			}
			if _, err := served(t, "    serves: "+other+"\n"); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), "only while Docker Hub names the pinned digest") {
				t.Errorf("with another digest: %v", err)
			}
		})
	}
}

func TestADateOfAPublisherOnDockerHubOnlyDelaysTheSoak(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		published, decided string
		want               []policy.Code
	}{
		"pushed long ago":            {"2026-05-12T12:00:00Z", "2026-05-26T09:00:00Z", []policy.Code{}},
		"pushed again after the bot": {"2026-05-20T09:00:00Z", "2026-05-26T09:00:00Z", []policy.Code{policy.Soaking}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, publisherCase)
			path := filepath.Join(directory, replay.CaseName)
			edit(t, path, "published_at: 2026-05-12T12:00:00Z", "published_at: "+test.published)
			edit(t, path, "as_of: 2026-05-20T12:00:00Z", "as_of: 2026-05-20T12:00:00Z\ndecided_at: "+test.decided)
			loaded, err := replay.Load(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.Rehearse(t.Context(), loaded, syntheticPolicy(t))
			if err != nil {
				t.Fatal(err)
			}
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.want) {
				t.Errorf("codes = %v, want %v", codes, test.want)
			}
		})
	}
}
