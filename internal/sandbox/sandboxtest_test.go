package sandbox_test

import (
	"os"
	"testing"

	"github.com/sharpintelligence/peephole/internal/sandbox"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == sandbox.EnterCommand {
		os.Exit(sandbox.Enter(os.Args[2], os.Stderr))
	}
	os.Exit(m.Run())
}
