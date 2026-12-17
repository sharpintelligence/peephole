package usage_test

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/usage"
)

func TestHideSecrets(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ content, want string }{
		"container":                 {"env:\n  - name: DB_PASSWORD\n    value: hunter2 # set here\n", "env:\n  - name: DB_PASSWORD\n    value: # set here\n"},
		"value before the name":     {"env:\n  - value: 'hunter2'\n    name: API_KEY\n", "env:\n  - value: ''\n    name: API_KEY\n"},
		"two on one line":           {"env: [{name: A_TOKEN, value: hunter2}, {name: B_SECRET, value: \"hunter2\"}, {name: PORT, value: 80}]", "env: [{name: A_TOKEN, value:}, {name: B_SECRET, value: \"\"}, {name: PORT, value: 80}]"},
		"mapping":                   {"environment:\n  POSTGRES_PASSWORD: hunter2\n  ACCESS_KEY: hunter2\n  TZ: UTC\n", "environment:\n  POSTGRES_PASSWORD:\n  ACCESS_KEY:\n  TZ: UTC\n"},
		"list":                      {"environment:\n  - WEB_TOKEN=hunter2\n  - \"DB_PASS=hunter2\"\n  - TZ=UTC\n", "environment:\n  - WEB_TOKEN=\n  - \"DB_PASS=\"\n  - TZ=UTC\n"},
		"arguments":                 {"args: [--password=hunter2, --api-key, hunter2, --token, --verbose]", "args: [--password=, --api-key,, --token, --verbose]"},
		"chart values":              {"auth:\n  adminPassword: hunter2\n  secretKey: hunter2\n  clientCredentials: 12345\n", "auth:\n  adminPassword:\n  secretKey:\n  clientCredentials:\n"},
		"address":                   {"DATABASE_URL: postgres://shop:hunter2@db/shop\nHOME: https://example.com/a@b\n", "DATABASE_URL:\nHOME: https://example.com/a@b\n"},
		"over lines":                {"env:\n  - name: PRIVATE_KEY\n    value: |\n      hunter2\n      hunter2\n  - name: TZ\n", "env:\n  - name: PRIVATE_KEY\n    value:\n\n\n  - name: TZ\n"},
		"written in another way":    {"TOKEN: \"hunter\\x32 hunter2\"\nTZ: UTC\n", "TOKEN:\nTZ: UTC\n"},
		"anchor and alias":          {"word: &word hunter2\nenv: {DB_PASSWORD: *word}\n", "word:\nenv: {DB_PASSWORD: *word}\n"},
		"beside wide characters":    {"a: [ü, {TOKEN: hunter2}]\n", "a: [ü, {TOKEN:}]\n"},
		"a variable to a file":      {"env: {DB_PASSWORD_FILE: /run/db, TOKEN_PATH: /run/t}\n", "env: {DB_PASSWORD_FILE: /run/db, TOKEN_PATH: /run/t}\n"},
		"a reference":               {"- name: DB_PASSWORD\n  valueFrom: {secretKeyRef: {name: db, key: password}}\nexistingSecret: db\nsecretName: db\n", "- name: DB_PASSWORD\n  valueFrom: {secretKeyRef: {name: db, key: password}}\nexistingSecret: db\nsecretName: db\n"},
		"switches and other words":  {"automountServiceAccountToken: true\nMONKEY: a\nKEYCLOAK_HOST: b\npassword: ''\ntoken:\nkeys: [a]\n", "automountServiceAccountToken: true\nMONKEY: a\nKEYCLOAK_HOST: b\npassword: ''\ntoken:\nkeys: [a]\n"},
		"the image of a key server": {"secretImage: registry.example/a:1\n", "secretImage: registry.example/a:1\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			lines := strings.Split(test.content, "\n")
			for number, text := range usage.HideSecrets("a.yaml", []byte(test.content)) {
				if !strings.Contains(text, usage.HiddenValue) {
					t.Errorf("line %d = %q, without saying that something is hidden", number, text)
				}
				lines[number-1] = strings.ReplaceAll(strings.ReplaceAll(text, " "+usage.HiddenValue, ""), usage.HiddenValue, "")
			}
			if got := strings.Join(lines, "\n"); got != test.want {
				t.Errorf("shown:\n%s\nwant:\n%s", got, test.want)
			}
		})
	}
	if hidden := usage.HideSecrets("a.txt", []byte("password: hunter2")); len(hidden) != 0 {
		t.Errorf("hidden = %v in a file that is not YAML", hidden)
	}
}
