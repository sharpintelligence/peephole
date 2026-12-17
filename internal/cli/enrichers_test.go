package cli

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/config"
)

func TestTheReportExpectsExactlyTheScannersTheControllerHas(t *testing.T) {
	t.Parallel()

	settings, err := config.Parse([]byte("version: 1\npolicy_file: p.yaml\nrepositories: [acme/shop]\ndatabase: {url_file: /db}\ngithub: {token_file: /token}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := reportOptions(settings, nil, nil).ScanConfigured, len(enrichers(settings)) > 0; got != want {
		t.Errorf("the report expects a scanner: %v, the controller has one: %v", got, want)
	}
}
