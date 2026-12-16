package change_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const (
	npmManifest = `
{
  "name": "shop",
  "dependencies": {
    "lodash": "^4.17.0",
    "ui": "^1.2.3"
  }
}
`
	npmLock = `
{
  "name": "shop",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "shop",
      "dependencies": {
        "lodash": "^4.17.0",
        "ui": "^1.2.3"
      }
    },
    "node_modules/helper": {
      "version": "3.0.0",
      "resolved": "https://registry.npmjs.org/helper/-/helper-3.0.0.tgz",
      "integrity": "{npm:helper@3.0.0}",
      "license": "MIT"
    },
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
      "integrity": "{npm:lodash@4.17.21}",
      "license": "MIT"
    },
    "node_modules/ui": {
      "version": "1.2.3",
      "resolved": "https://registry.npmjs.org/ui/-/ui-1.2.3.tgz",
      "integrity": "{npm:ui@1.2.3}",
      "license": "MIT",
      "dependencies": {
        "helper": "^3.0.0"
      }
    }
  }
}
`
	goModule = `
module example.com/shop

go 1.27

require (
	example.com/tool v1.4.0
	example.com/web v1.2.3
)

require example.com/deep v0.3.0 // indirect
`
	goSums = `
example.com/deep v0.3.0 {go:example.com/deep@v0.3.0}
example.com/deep v0.3.0/go.mod {go:example.com/deep@v0.3.0/go.mod}
example.com/tool v1.4.0 {go:example.com/tool@v1.4.0}
example.com/tool v1.4.0/go.mod {go:example.com/tool@v1.4.0/go.mod}
example.com/web v1.0.0 {go:example.com/web@v1.0.0}
example.com/web v1.0.0/go.mod {go:example.com/web@v1.0.0/go.mod}
example.com/web v1.2.3 {go:example.com/web@v1.2.3}
example.com/web v1.2.3/go.mod {go:example.com/web@v1.2.3/go.mod}
`
	yarnLock = `
# yarn lockfile v1


lodash@^4.17.0:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#{sha1:lodash@4.17.21}"
  integrity {npm:lodash@4.17.21}

ui@^1.2.3:
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/ui/-/ui-1.2.3.tgz#{sha1:ui@1.2.3}"
  integrity {npm:ui@1.2.3}
  dependencies:
    lodash "^4.17.0"
`
)

func replace(text string, pairs ...string) string {
	for pair := range slices.Chunk(pairs, 2) {
		if !strings.Contains(text, pair[0]) {
			panic("fixture does not contain " + pair[0])
		}
		text = strings.ReplaceAll(text, pair[0], pair[1])
	}
	return text
}

func image(name, version string) string {
	return "  image: registry.example/" + name + ":" + version + "@sha256:{hex:registry.example/" + name + "@" + version + "}\n"
}

func uiBump(text string) string {
	return replace(text, "1.2.3", "1.2.4")
}

func TestGenuineUpdatesPass(t *testing.T) {
	t.Parallel()

	for name, files := range map[string][]change.File{
		"npm": {edited("package.json", npmManifest, uiBump(npmManifest)), edited("package-lock.json", npmLock, uiBump(npmLock))},
		"Go": {
			edited("go.mod", goModule, replace(goModule, "tool v1.4.0", "tool v1.4.1")),
			edited("go.sum", goSums, replace(goSums, "v1.4.0", "v1.4.1")),
		},
		"yarn":  {edited("yarn.lock", yarnLock, uiBump(yarnLock))},
		"image": {edited("a.yaml", "a:\n"+image("web", "1.2.3"), "a:\n"+image("web", "1.2.4"))},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if decision, result := judge(t, files); decision.CodeOutcome != policy.Merge {
				t.Errorf("reasons = %+v\n%s", decision.Reasons, explain(result))
			}
		})
	}
}

func TestReviewedBypassesAreRefused(t *testing.T) {
	t.Parallel()

	bumped := uiBump(npmLock)
	lodash := `"resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
      "integrity": "{npm:lodash@4.17.21}",`
	evil := `"resolved": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz",`
	manifest := edited("package.json", npmManifest, uiBump(npmManifest))
	for name, files := range map[string][]change.File{
		"lock entry points at another package without integrity": {manifest, edited("package-lock.json", npmLock, replace(bumped, lodash, evil))},
		"new lock entry without anything to check": {manifest, edited("package-lock.json", npmLock, replace(bumped, `    "node_modules/helper": {`, `    "node_modules/evil": {
      "version": "1.0.0"
    },
    "node_modules/helper": {`))},
		"integrity removed": {manifest, edited("package-lock.json", npmLock, replace(bumped, `
      "integrity": "{npm:lodash@4.17.21}",`, ""))},
		"yarn entry points at another package without integrity": {edited("yarn.lock", yarnLock, replace(uiBump(yarnLock), `lodash/-/lodash-4.17.21.tgz#{sha1:lodash@4.17.21}"
  integrity {npm:lodash@4.17.21}`, `evil/-/evil-1.0.0.tgz"`))},
		"major image update next to a manifest": {
			manifest, edited("package-lock.json", npmLock, bumped),
			edited("Dockerfile", "FROM node:20.1.0@sha256:{hex:node@20.1.0}\n", "FROM node:24.0.0@sha256:{hex:node@24.0.0}\n"),
		},
		"manifest in another directory moves elsewhere": {
			edited("a/package.json", npmManifest, replace(npmManifest, "^1.2.3", "^9.0.0")),
			edited("b/package.json", npmManifest, uiBump(npmManifest)), edited("b/package-lock.json", npmLock, bumped),
		},
		"Go downgrade to sums that were already there": {
			edited("go.mod", goModule, replace(goModule, "web v1.2.3", "web v1.0.0", "tool v1.4.0", "tool v1.4.1")),
			edited("go.sum", goSums, replace(goSums, "v1.4.0", "v1.4.1")),
		},
		"several old versions of one new version": {
			edited("a.yaml", "a:\n"+image("web", "3.0.0"), "a:\n"+image("web", "3.1.0")),
			edited("b.yaml", "b:\n"+image("web", "2.0.0"), "b:\n"+image("web", "3.1.0")),
		},
		"versions swapped between files": {
			edited("a.yaml", "a:\n"+image("web", "1.3.0"), "a:\n"+image("web", "1.2.0")),
			edited("b.yaml", "b:\n"+image("web", "1.2.0"), "b:\n"+image("web", "1.3.0")),
			edited("c.yaml", "c:\n"+image("api", "1.0.0"), "c:\n"+image("api", "1.0.1")),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			decision, result := judge(t, files)
			if decision.CodeOutcome != policy.NeedsPerson {
				t.Errorf("outcome = %s, want %s\n%s", decision.CodeOutcome, policy.NeedsPerson, explain(result))
			}
		})
	}
}
