package uvlock_test

import (
	"fmt"
	"strings"

	"github.com/sharpintelligence/peephole/internal/uvlock"
)

func ExampleCompare() {
	before := `version = 1
requires-python = ">=3.12"

[[package]]
name = "acme-example-glob"
version = "3.4.0"
source = { registry = "https://pypi.org/simple" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/aa/acme_example_glob-3.4.0-py3-none-any.whl", hash = "sha256:1111111111111111111111111111111111111111111111111111111111111111", size = 927, upload-time = "2026-01-10T08:00:00Z" },
]
`
	after := strings.NewReplacer("3.4.0", "3.4.1", "/aa/", "/bb/", "sha256:1", "sha256:2", "2026-01-10", "2026-03-01").Replace(before)

	for _, moved := range uvlock.Compare([]byte(before), []byte(after)).Moved {
		fmt.Println(moved.Name, moved.OldVersion, moved.NewVersion, moved.Files[0].URL)
	}
	fmt.Println(uvlock.Compare([]byte(before), []byte(strings.Replace(after, ">=3.12", ">=3.8", 1))).Problems)
	update := uvlock.Compare([]byte(before), []byte(after)).Moved[0].Update("services/api/uv.lock")
	fmt.Println(update.Datasource, update.Package, update.Kind, update.Files, update.Indirect, update.LockedFiles)
	// Output:
	// acme-example-glob 3.4.0 3.4.1 https://files.pythonhosted.org/packages/bb/acme_example_glob-3.4.1-py3-none-any.whl
	// [new file, line 2: only the version, the sdist and the wheels of a package from pypi.org may differ, and this line was "requires-python = \">=3.12\""]
	// pypi acme-example-glob patch [services/api/uv.lock] true [https://files.pythonhosted.org/packages/bb/acme_example_glob-3.4.1-py3-none-any.whl]
}
