package upstream

import (
	"io"
	"net/http"
	"net/http/httptest"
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

func TestRememberedIndexesAreLimited(t *testing.T) {
	t.Parallel()

	const emptyObject = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(writer, "{}") }))
	t.Cleanup(server.Close)
	resolver := New(server.Client(), "", time.Now)
	for index := range maxCachedReleases {
		resolver.indexes[strconv.Itoa(index)] = nil
	}
	manifests := &manifestReader{resolver: resolver, image: parseImageName("example.com/web")}
	if _, err := manifests.platforms(t.Context(), emptyObject); err != nil || len(resolver.indexes) != 1 {
		t.Errorf("%d indexes are remembered after the limit, %v", len(resolver.indexes), err)
	}
}
