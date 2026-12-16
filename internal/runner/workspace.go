package runner

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/sharpintelligence/peephole/internal/review"
)

func writeBundle(workspace string, bundle review.Bundle) error {
	encoded, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	directory := filepath.Join(workspace, bundleDirectory)
	for _, path := range []string{filepath.Join(directory, questionsName), filepath.Join(workspace, resultDirectory)} {
		if err := os.MkdirAll(path, privateDirectory); err != nil {
			return err
		}
	}
	files := map[string][]byte{bundleName: encoded, schemaName: review.ReportSchema}
	names := map[review.Question]bool{}
	for _, question := range review.RequiredQuestions() {
		names[question] = true
	}
	for index, prompt := range bundle.Questions {
		if !names[prompt.Question] {
			return fmt.Errorf("this runner does not know the question %q", prompt.Question)
		}
		files[filepath.Join(questionsName, fmt.Sprintf("%d-%s.md", index+1, prompt.Question))] = []byte(prompt.Text)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(directory, name), content, privateFile); err != nil {
			return err
		}
	}
	return nil
}

// readVerdict never follows a link out of the result directory, because the
// command chooses what the file is.
func readVerdict(workspace string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Join(workspace, resultDirectory))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNoVerdict, err)
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(verdictName)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNoVerdict, err)
	}
	if !info.Mode().IsRegular() || info.Size() > review.MaxReportBytes {
		return nil, fmt.Errorf("%w: it must be a regular file of at most %d bytes", errNoVerdict, review.MaxReportBytes)
	}
	file, err := root.Open(verdictName)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNoVerdict, err)
	}
	defer func() { _ = file.Close() }()
	return io.ReadAll(io.LimitReader(file, review.MaxReportBytes+1))
}
