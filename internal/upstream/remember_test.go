package upstream

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestRememberedAnswersAreLimited(t *testing.T) {
	t.Parallel()

	resolver := New(http.DefaultClient, "", time.Now)
	for index := range maxCachedReleases {
		resolver.remember(strconv.Itoa(index), facts.Release{})
	}
	if len(resolver.answers) != maxCachedReleases {
		t.Errorf("%d answers are remembered before the limit", len(resolver.answers))
	}
	resolver.remember("one more", facts.Release{})
	if len(resolver.answers) != 1 {
		t.Errorf("%d answers are remembered after the limit", len(resolver.answers))
	}
}
