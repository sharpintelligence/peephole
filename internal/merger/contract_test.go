package merger_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/merger"
)

const envScenario = "PEEPHOLE_CONTRACT_SCENARIO"

// scenario is one request to the real doorstep, sent once for each answer it
// should get. The test in testdata/doorstep_contract.go.txt writes it.
type scenario struct {
	URL        string   `json:"url"`
	TokenFile  string   `json:"token_file"`
	Repository string   `json:"repository"`
	Number     int      `json:"number"`
	Head       string   `json:"head"`
	Base       string   `json:"base"`
	Migration  bool     `json:"migration"`
	Want       []string `json:"want"`
}

// TestContractWithDoorstep runs only for `just doorstep-contract`.
func TestContractWithDoorstep(t *testing.T) {
	t.Parallel()

	path := os.Getenv(envScenario)
	if path == "" {
		t.Skipf("%s is unset: run just doorstep-contract", envScenario)
	}
	content, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // the recipe names the file
	if err != nil {
		t.Fatal(err)
	}
	var given scenario
	if err := json.Unmarshal(content, &given); err != nil {
		t.Fatal(err)
	}
	asked := request()
	asked.Repository, asked.Number, asked.HeadSHA, asked.BaseSHA, asked.Migration = given.Repository, given.Number, given.Head, given.Base, given.Migration
	asked.PolicyVersion = "sha256:" + strings.Repeat("0123456789abcdef", 4)
	client := merger.NewClient(given.URL, given.TokenFile)
	for index, want := range given.Want {
		answer, err := client.Ask(t.Context(), asked)
		if err != nil {
			t.Errorf("answer %d: %v", index+1, err)
		}
		if got := describe(answer); got != want {
			t.Errorf("answer %d = %q, want %q: %+v", index+1, got, want, answer)
		}
		if answer.State == merger.Merged && !answer.AlreadyMerged && answer.Migration != given.Migration && given.Migration {
			t.Errorf("answer %d lost the migration: %+v", index+1, answer)
		}
	}
}

func describe(answer merger.Answer) string {
	text := string(answer.State)
	if answer.Code != "" {
		text += " " + answer.Code
	}
	if answer.AlreadyMerged {
		text += " already"
	}
	return text
}
