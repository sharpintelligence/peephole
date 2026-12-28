package cli

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/sharpintelligence/peephole/internal/buildinfo"
	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/pinfix"
)

func TestPlannerKnowsTheRulesAndHostsOfTheConfiguration(t *testing.T) {
	t.Parallel()

	fixes := config.Fixes{
		Pins:  map[string][]pinfix.Rule{"acme/shop": {{File: "x.yml", Version: "v"}}},
		Hosts: map[string]pinfix.Host{"get.example.org": {Repository: "acme/tool", Tag: "v{version}"}},
	}
	planned, err := planner(nil, "agent/peephole/", fixes)
	if err != nil || planned.Prefix != "agent/peephole/" || len(planned.Rules["acme/shop"]) != 1 || planned.Resolver.Hosts["get.example.org"] != fixes.Hosts["get.example.org"] || len(planned.Resolver.Keys) != 0 {
		t.Fatalf("planner = %+v, %v", planned, err)
	}
	if without, err := planner(nil, "agent/peephole/", config.Fixes{}); err != nil || len(without.Resolver.Hosts) != 0 || len(without.Rules) != 0 {
		t.Fatalf("planner = %+v, %v", without, err)
	}
}

func writeSigningKey(t *testing.T) (file, fingerprint string) {
	t.Helper()
	entity, err := openpgp.NewEntity("peephole test key", "", "test@example.invalid", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		t.Fatal(err)
	}
	var text bytes.Buffer
	encoder, err := armor.Encode(&text, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(entity.Serialize(encoder), encoder.Close()); err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(t.TempDir(), "keys.asc")
	if err := os.WriteFile(file, text.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return file, hex.EncodeToString(entity.PrimaryKey.Fingerprint)
}

func TestPlannerReadsTheKeysOfTheConfigurationOnce(t *testing.T) {
	t.Parallel()

	file, fingerprint := writeSigningKey(t)
	planned, err := planner(nil, "agent/peephole/", config.Fixes{Keys: map[string]pinfix.SigningKeys{"Acme/Tool": {File: file, Fingerprints: []string{fingerprint}}}})
	if err != nil || len(planned.Resolver.Keys) != 1 || !slices.Equal(planned.Resolver.Keys["acme/tool"].Fingerprints(), []string{strings.ToUpper(fingerprint)}) || planned.Resolver.OpenPGP == nil {
		t.Fatalf("planner = %+v, %v", planned.Resolver.Keys, err)
	}
	for name, test := range map[string]struct {
		keys pinfix.SigningKeys
		want error
		text string
	}{
		"a file that is not there":            {pinfix.SigningKeys{File: file + ".missing", Fingerprints: []string{fingerprint}}, fs.ErrNotExist, "fixes.keys: Acme/Tool: "},
		"a fingerprint that the file lacks":   {pinfix.SigningKeys{File: file, Fingerprints: []string{strings.Repeat("0", 40)}}, pinfix.ErrKeys, "fixes.keys: Acme/Tool: " + file + ": invalid signing keys: the file has no readable primary key with fingerprint 0000"},
		"a second fingerprint the file lacks": {pinfix.SigningKeys{File: file, Fingerprints: []string{fingerprint, strings.Repeat("0", 40)}}, pinfix.ErrKeys, "no readable primary key"},
		"a directory":                         {pinfix.SigningKeys{File: filepath.Dir(file), Fingerprints: []string{fingerprint}}, nil, "fixes.keys: Acme/Tool: "},
		"a file that holds something else":    {pinfix.SigningKeys{File: os.Args[0], Fingerprints: []string{fingerprint}}, pinfix.ErrKeys, "not one block of ASCII armor"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fixes := config.Fixes{Enabled: true, BranchPrefix: config.DefaultBranchPrefix, APIURL: "https://api.github.com", GitHub: config.FixCredentials{TokenFile: "/token"}, Keys: map[string]pinfix.SigningKeys{"Acme/Tool": test.keys}}
			if _, err := planner(nil, fixes.BranchPrefix, fixes); err == nil || test.want != nil && !errors.Is(err, test.want) || !strings.Contains(err.Error(), test.text) {
				t.Fatalf("planner: %v", err)
			}
			if proposer, err := fixer(&config.Config{Fixes: fixes}, nil); err == nil || proposer != nil || !strings.Contains(err.Error(), test.text) {
				t.Fatalf("serve would start: %v", err)
			}
		})
	}
}

func TestConfigValidateReadsTheKeysAsServeDoes(t *testing.T) {
	t.Parallel()

	file, fingerprint := writeSigningKey(t)
	for name, test := range map[string]struct {
		keys     pinfix.SigningKeys
		disabled bool
		valid    bool
	}{
		"a key file with the fingerprint":               {keys: pinfix.SigningKeys{File: file, Fingerprints: []string{fingerprint}}, valid: true},
		"no key file":                                   {keys: pinfix.SigningKeys{File: file + ".missing", Fingerprints: []string{fingerprint}}},
		"a key file without the fingerprint":            {keys: pinfix.SigningKeys{File: file, Fingerprints: []string{strings.Repeat("0", 40)}}},
		"no key file, which serve does not read either": {keys: pinfix.SigningKeys{File: file + ".missing", Fingerprints: []string{fingerprint}}, disabled: true, valid: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := t.TempDir()
			configFile := filepath.Join(directory, "config.yaml")
			text := fmt.Sprintf("version: 1\npolicy_file: policy.yaml\nrepositories: [acme/shop]\ndatabase: {url_file: /db}\ngithub: {token_file: /token}\n"+
				"fixes: {enabled: %t, repositories: [acme/shop], github: {token_file: /fixes}, keys: {acme/tool: {file: %q, fingerprints: [%q]}}}\n", !test.disabled, test.keys.File, test.keys.Fingerprints[0])
			if err := errors.Join(os.WriteFile(configFile, []byte(text), 0o600), os.WriteFile(filepath.Join(directory, "policy.yaml"), []byte("version: 1\nupdate_bot: {id: 7, login: \"updates[bot]\"}\n"), 0o600)); err != nil {
				t.Fatal(err)
			}
			settings, _, err := config.Load(configFile)
			if err != nil {
				t.Fatal(err)
			}
			_, starts := fixer(settings, nil)
			var stdout, stderr bytes.Buffer
			code := Run(t.Context(), []string{"config", "validate", "--config", configFile}, &stdout, &stderr, buildinfo.Info{})
			if test.valid {
				if code != ExitSuccess || starts != nil || !strings.HasPrefix(stdout.String(), "configuration is valid") {
					t.Fatalf("exit code %d, output %q %q, serve: %v", code, stdout.String(), stderr.String(), starts)
				}
				return
			}
			if code != ExitFailure || starts == nil || stdout.Len() != 0 || stderr.String() != "peephole: "+starts.Error()+"\n" {
				t.Fatalf("exit code %d, output %q %q, serve: %v", code, stdout.String(), stderr.String(), starts)
			}
		})
	}
}
