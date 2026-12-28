package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/buildinfo"
	"github.com/sharpintelligence/peephole/internal/config"
)

// TestAHostOfThePolicyNeedsItsProjectAndKeys starts serve and config validate
// with fixes switched off, because an approval rests on the same sections. A
// configuration that passes gets as far as the missing file of the database.
func TestAHostOfThePolicyNeedsItsProjectAndKeys(t *testing.T) {
	t.Parallel()

	file, fingerprint := writeSigningKey(t)
	const (
		host    = "get.example.org: {repository: acme/tool, tag: \"v{version}\"}"
		entry   = "dockerfile_args: [{arg: TOOL_VERSION, repository: Acme/Tool, hosts: [get.example.org]}]"
		started = "read database URL"
	)
	keys := fmt.Sprintf("acme/tool: {file: %q, fingerprints: [%q]}", file, fingerprint)
	for name, test := range map[string]struct {
		hosts, keys, policy string
		want                string
		judges              bool
	}{
		"everything":              {host, keys, entry, "", true},
		"no host in the policy":   {"", "", strings.Replace(entry, "[get.example.org]", "[]", 1), "", false},
		"hosts only for fixes":    {host, strings.Replace(keys, "keys.asc", "missing.asc", 1), "", "", false},
		"a host that is missing":  {strings.Replace(host, "get.", "dl.", 1), keys, entry, "dockerfile_args of TOOL_VERSION: the host get.example.org is not listed in fixes.hosts", false},
		"a host of another":       {strings.Replace(host, "acme/tool", "acme/other", 1), keys, entry, "dockerfile_args of TOOL_VERSION: the host get.example.org is listed for Acme/Tool, and in fixes.hosts of the configuration for acme/other", false},
		"another form of tag":     {strings.Replace(host, "\"v{", "\"{", 1), keys, entry, "dockerfile_args of TOOL_VERSION: releases have the tag v{version}, and in fixes.hosts of the configuration get.example.org has the tag {version}", false},
		"no keys":                 {host, "", entry, "dockerfile_args of TOOL_VERSION: the host get.example.org needs the keys of acme/tool in fixes.keys", false},
		"keys of another":         {host, strings.Replace(keys, "acme/tool", "acme/other", 1), entry, "needs the keys of acme/tool in fixes.keys", false},
		"a key file that is gone": {host, strings.Replace(keys, "keys.asc", "missing.asc", 1), entry, "fixes.keys: acme/tool: open ", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := t.TempDir()
			configFile := filepath.Join(directory, "config.yaml")
			text := fmt.Sprintf("version: 1\npolicy_file: policy.yaml\nrepositories: [acme/shop]\ndatabase: {url_file: /missing/db}\ngithub: {token_file: /token}\nfixes: {hosts: {%s}, keys: {%s}}\n", test.hosts, test.keys)
			rules := "version: 1\nupdate_bot: {id: 7, login: \"updates[bot]\"}\n" + test.policy + "\n"
			if err := errors.Join(os.WriteFile(configFile, []byte(text), 0o600), os.WriteFile(filepath.Join(directory, "policy.yaml"), []byte(rules), 0o600)); err != nil {
				t.Fatal(err)
			}
			var checked, served, stdout bytes.Buffer
			code := Run(t.Context(), []string{"config", "validate", "--config", configFile}, &stdout, &checked, buildinfo.Info{})
			if (code == ExitSuccess) != (test.want == "") || !strings.Contains(checked.String(), test.want) {
				t.Errorf("config validate: %d, %q", code, checked.String())
			}
			want := test.want
			if want == "" {
				want = started
			}
			if code := Run(t.Context(), []string{"serve", "--config", configFile}, &stdout, &served, buildinfo.Info{}); code != ExitFailure || !strings.Contains(served.String(), want) {
				t.Errorf("serve: %d, %q", code, served.String())
			}
			settings, parsed, err := config.Load(configFile)
			if err != nil {
				t.Fatal(err)
			}
			judge, err := downloadJudge(settings, parsed, nil, nil)
			if (err != nil) != (test.want != "") || (judge != nil) != test.judges {
				t.Fatalf("judge = %v, %v", judge, err)
			}
			if judge != nil && (judge.CredentialRepository != "acme/shop" || len(judge.Resolver.Hosts) != 1 || len(judge.Resolver.Keys) != 1 || judge.Resolver.OpenPGP == nil) {
				t.Errorf("judge = %+v", judge.Resolver)
			}
		})
	}
}
