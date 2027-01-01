package uvlock_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/pypi/pypitest"
	"github.com/sharpintelligence/peephole/internal/uvlock"
)

const (
	projectGlob = "acme-example-glob"
	projectText = "[build-system]\nrequires = [\n    \"acme-example-build>=1.0.0\",\n]\n\n[project]\nname = \"acme-example-app\"\nrequires-python = \">=3.12\"\ndependencies = [\n" +
		"    \"Acme_Example.Glob[fast]>=3.0.0\",\n    \"acme-example-match>=1.0.0\",\n]\n\n[dependency-groups]\ndev = [\n    \"acme-example-glob==3.4.0 ; python_version >= '3.12'\",\n]\n"
	metadataText = "\n[package.metadata]\nrequires-dist = [\n    { name = \"acme-example-glob\", extras = [\"fast\"], specifier = \">=3.0.0\" },\n    { name = \"acme-example-match\", specifier = \">=1.0.0\" },\n]\n" +
		"\n[package.metadata.requires-dev]\ndev = [{ name = \"acme-example-glob\", marker = \"python_full_version >= '3.12'\", specifier = \"==3.4.0\" }]\n"
)

func projectLock(release, metadata string) string {
	const uploaded = "2026-01-10T08:00:00.000000Z"
	locked := func(name, release string) pypitest.Package {
		return pypitest.Package{Name: name, Version: release, Files: []pypitest.File{pypitest.Wheel(name, release, uploaded)}}
	}
	return pypitest.LockText([]string{projectGlob}, locked(projectGlob, release), locked("acme-example-match", "1.0.0")) + metadata
}

func raisedBoth(text string) string {
	return strings.NewReplacer(">=3.0.0", ">=3.4.1", "==3.4.0", "==3.4.1").Replace(text)
}

func TestAProjectThatAsksForWhatItsLockFileInstalls(t *testing.T) {
	t.Parallel()

	result := uvlock.CompareWithProject([]byte(projectLock("3.4.0", metadataText)), []byte(projectLock("3.4.1", raisedBoth(metadataText))),
		uvlock.Project{Before: []byte(projectText), After: []byte(raisedBoth(projectText))})
	if len(result.Problems) > 0 || !slices.Equal(summary(result), []string{"glob 3.4.0->3.4.1 direct"}) || !result.Moved[0].Raised {
		t.Errorf("result = %+v", result)
	}
	if path := uvlock.ProjectOf("services/api/uv.lock"); path != "services/api/pyproject.toml" {
		t.Errorf("path = %s", path)
	}
}

func TestOtherChangesOfAProjectNeedAPerson(t *testing.T) {
	t.Parallel()

	const differ = "may differ, and this line was"
	replaced := func(old, replacement string) func(string) string {
		return func(text string) string { return strings.Replace(raisedBoth(text), old, replacement, 1) }
	}
	for name, test := range map[string]struct {
		project  func(string) string
		metadata func(string) string
		release  string
		problem  string
	}{
		"another name":                {project: replaced("acme-example-match", "acme-example-watch"), problem: differ},
		"another extra":               {project: replaced("[fast]", "[slow]"), problem: differ},
		"another operator":            {project: replaced("Glob[fast]>=", "Glob[fast]=="), problem: differ},
		"another marker":              {project: replaced("python_version >= '3.12'", "python_version >= '3.13'"), problem: differ},
		"another Python":              {project: replaced(`requires-python = ">=3.12"`, `requires-python = ">=3.13"`), problem: differ},
		"another name of the app":     {project: replaced("acme-example-app", "acme-example-apt"), problem: differ},
		"a new line":                  {project: replaced("dependencies = [\n", "dependencies = [\n    \"acme-example-new>=1.0.0\",\n"), problem: "pyproject.toml has 19 lines and had 18"},
		"line ends of another system": {project: replaced(",\n", ",\r\n"), problem: differ},
		"a tool for the build":        {project: replaced("build>=1.0.0", "build>=1.1.0"), problem: "pyproject.toml, line 3: a requirement may differ only in [project]"},
		"only the project":            {metadata: func(text string) string { return text }, problem: "do not change the same requirements: 2 in the one and 0 in the other"},
		"only the lock file":          {project: func(text string) string { return text }, problem: "new file, line"},
		"another version in the lock": {metadata: replaced(">=3.4.1", ">=3.4.2"), problem: "do not change the same requirements"},
		"another version than the one installed": {
			project: func(text string) string { return strings.Replace(text, ">=3.0.0", ">=3.3.0", 1) }, metadata: func(text string) string { return strings.Replace(text, ">=3.0.0", ">=3.3.0", 1) },
			problem: "asks for acme-example-glob >=3.3.0, which is not the version that uv.lock moves it to",
		},
		"a package that does not move": {
			project: func(text string) string { return strings.Replace(text, "match>=1.0.0", "match>=1.0.1", 1) }, metadata: func(text string) string { return strings.Replace(text, ">=1.0.0", ">=1.0.1", 1) },
			problem: "asks for acme-example-match >=1.0.1",
		},
		"a lower bound than before": {
			project: replaced("==3.4.1", "==3.4.1"), release: "3.4.1", problem: "3.4.1 is not known to be higher than 9.0.0",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before, metadata := projectText, metadataText
			if name == "a lower bound than before" {
				before, metadata = strings.Replace(before, ">=3.0.0", ">=9.0.0", 1), strings.Replace(metadata, ">=3.0.0", ">=9.0.0", 1)
			}
			project, after := strings.ReplaceAll(raisedBoth(before), ">=9.0.0", ">=3.4.1"), strings.ReplaceAll(raisedBoth(metadata), ">=9.0.0", ">=3.4.1")
			if test.project != nil && test.release == "" {
				project = test.project(before)
			}
			if test.metadata != nil {
				after = test.metadata(metadata)
			}
			result := uvlock.CompareWithProject([]byte(projectLock("3.4.0", metadata)), []byte(projectLock("3.4.1", after)), uvlock.Project{Before: []byte(before), After: []byte(project)})
			if !strings.Contains(strings.Join(result.Problems, "\n"), test.problem) || len(result.Problems) == 0 || len(result.Moved) > 0 {
				t.Errorf("result = %+v, want the problem %q", result, test.problem)
			}
		})
	}
}

func TestRequirementsOutsideTheProjectStayTheSame(t *testing.T) {
	t.Parallel()

	project := uvlock.Project{Before: []byte(projectText), After: []byte(raisedBoth(projectText))}
	for name, change := range map[string]func(string) string{
		"an override": func(lock string) string {
			return strings.Replace(lock, "\n[[package]]", "\n[manifest]\noverrides = [{ name = \"acme-example-glob\", specifier = \">=3.0.0\" }]\n\n[[package]]", 1)
		},
		"another project": func(lock string) string {
			return strings.Replace(lock, `virtual = "."`, `virtual = "services/other"`, 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before, after := change(projectLock("3.4.0", metadataText)), change(projectLock("3.4.1", metadataText))
			result := uvlock.CompareWithProject([]byte(before), []byte(raisedBoth(after)), project)
			if len(result.Problems) == 0 || len(result.Moved) > 0 {
				t.Errorf("result = %+v", result)
			}
		})
	}
}

// TestARaiseThatOnlyTheLockFilePutsInTheProject has as many raises in both
// files, but the one of pyproject.toml is for a build or a tool, which does not
// install from uv.lock.
func TestARaiseThatOnlyTheLockFilePutsInTheProject(t *testing.T) {
	t.Parallel()

	const requirement, metadata = "    \"acme-example-glob>=3.4.0\",\n]\n", "\n[package.metadata]\nrequires-dist = [{ name = \"acme-example-glob\", specifier = \">=3.4.0\" }]\n"
	raised := func(text string) string { return strings.Replace(text, ">=3.4.0", ">=3.4.1", 1) }
	for table, refused := range map[string]bool{
		"[project]\ndependencies = [\n":                        false,
		"[project.optional-dependencies]\nfast = [\n":          false,
		"[dependency-groups]\ndev = [\n":                       false,
		"[build-system]\nrequires = [\n":                       true,
		"[build-system] # [project]\nrequires = [\n":           true,
		"[tool.uv]\noverride-dependencies = [\n":               true,
		"[[tool.uv.dependency-metadata]]\nrequires-dist = [\n": true,
		"[project]\nname = \"app\"\n\n[tool.acme]\nlist = [\n": true,
		"build-system.requires = [\n":                          true,
	} {
		before := table + requirement
		result := uvlock.CompareWithProject([]byte(projectLock("3.4.0", metadata)), []byte(projectLock("3.4.1", raised(metadata))),
			uvlock.Project{Before: []byte(before), After: []byte(raised(before))})
		if (len(result.Problems) > 0) != refused || (len(result.Moved) == 0) != refused {
			t.Errorf("%q: result = %+v, want refused %t", table, result, refused)
		}
	}
}

func TestALargeProjectNeedsAPerson(t *testing.T) {
	t.Parallel()

	lock := []byte(projectLock("3.4.0", metadataText))
	if result := uvlock.CompareWithProject(lock, lock, uvlock.Project{After: make([]byte, 2<<20)}); len(result.Problems) != 1 {
		t.Errorf("result = %+v", result)
	}
}
