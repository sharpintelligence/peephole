package rendering_test

import (
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/guard"
)

// TestAPanicWhileFilesAreReadCanBeCaught has files read at the same time, each
// in a goroutine whose panic nobody else could catch.
func TestAPanicWhileFilesAreReadCanBeCaught(t *testing.T) {
	t.Parallel()

	f := newFixture(files{"deploy/web/Chart.lock": strings.Replace(base["deploy/web/Chart.lock"], "1.2.3", "1.3.0", 1)})
	f.repository.broken = base["deploy/web/values.yaml"]
	err := guard.Call(t.Context(), slog.New(slog.DiscardHandler), "rendering", func() error { return f.enricher().Enrich(t.Context(), &f.snapshot) })
	if !errors.Is(err, guard.ErrPanic) {
		t.Errorf("error = %v", err)
	}
}
