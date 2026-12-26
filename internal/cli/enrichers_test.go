package cli

import (
	"fmt"
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/govulndb"
	"github.com/sharpintelligence/peephole/internal/store"
)

func TestTheReportExpectsAnImageScanExactlyWhenTheControllerHasOne(t *testing.T) {
	t.Parallel()

	for _, scan := range []string{"", "scan: {token_hashes: [\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"], platforms: [linux/amd64]}\n"} {
		settings, err := config.Parse([]byte("version: 1\npolicy_file: p.yaml\nrepositories: [acme/shop]\ndatabase: {url_file: /db}\ngithub: {token_file: /token}\n" + scan))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := reportOptions(settings, nil, nil).ScanConfigured, len(scanEnrichers(settings, nil, nil, nil)) > 0; got != want || (scan != "") != got {
			t.Errorf("scan %q: the report expects one: %v, the controller has one: %v", scan, got, want)
		}
	}
}

func TestEveryInstallationHasItsEnrichers(t *testing.T) {
	t.Parallel()

	fixed := []string{"*action.Advisories", "*action.Enricher", "*action.ToolAdvisories", "*chartimage.Enricher", "*govulndb.Enricher", "*pypi.Enricher"}
	for name, test := range map[string]struct {
		settings config.Config
		more     []string
	}{
		"nothing configured": {},
		"image scans":        {config.Config{Scan: &config.Scan{}}, []string{"*advisory.Enricher"}},
		"rendering":          {config.Config{Rendering: &config.Rendering{}}, []string{"*rendering.Enricher"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var got []string
			for _, enricher := range enrichers(&test.settings, nil, nil, nil, github.Upstream{}, &action.Enricher{}, nil, nil, nil) {
				got = append(got, fmt.Sprintf("%T", enricher))
				if modules, found := enricher.(*govulndb.Enricher); found {
					if _, stored := modules.States.(*store.Store); !stored {
						t.Errorf("the states of the Go vulnerability database are kept in %T", modules.States)
					}
				}
			}
			slices.Sort(got)
			want := slices.Sorted(slices.Values(slices.Concat(fixed, test.more)))
			if !slices.Equal(got, want) {
				t.Errorf("enrichers = %q, want %q", got, want)
			}
		})
	}
}
