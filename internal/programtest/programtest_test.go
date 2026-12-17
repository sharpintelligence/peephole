package programtest_test

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

var executableWrite = regexp.MustCompile(`os\.WriteFile\([^\n]*0o7[0-7]{2}`)

func TestNoTestWritesAProgramWithoutProgramtest(t *testing.T) {
	t.Parallel()

	packages := os.DirFS("..")
	err := fs.WalkDir(packages, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, "_test.go") || strings.HasPrefix(path, "programtest/") {
			return err
		}
		content, err := fs.ReadFile(packages, path)
		if err != nil {
			return err
		}
		for number, line := range strings.Split(string(content), "\n") {
			if executableWrite.MatchString(line) {
				t.Errorf("%s:%d writes a program that a test runs with os.WriteFile; use programtest.Write, or Linux can refuse to run it with 'text file busy'", path, number+1)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
