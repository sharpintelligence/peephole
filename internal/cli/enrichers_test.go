package cli

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/config"
)

func TestTheReportExpectsAnImageScanExactlyWhenTheControllerHasOne(t *testing.T) {
	t.Parallel()

	for _, scan := range []string{"", "scan: {token_hashes: [\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"], platforms: [linux/amd64]}\n"} {
		settings, err := config.Parse([]byte("version: 1\npolicy_file: p.yaml\nrepositories: [acme/shop]\ndatabase: {url_file: /db}\ngithub: {token_file: /token}\n" + scan))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := reportOptions(settings, nil, nil).ScanConfigured, len(enrichers(settings, nil, nil, nil)) > 0; got != want || (scan != "") != got {
			t.Errorf("scan %q: the report expects one: %v, the controller has one: %v", scan, got, want)
		}
	}
}
