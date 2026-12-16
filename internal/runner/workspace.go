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

// readVerdict reads the file through a directory that was opened before the
// command ran, because the command can replace everything in its workspace. It
// opens the file without waiting and checks what it opened, so that neither a
// link nor a pipe gets in its way.
func readVerdict(result *os.Root) ([]byte, error) {
	named, err := result.Lstat(verdictName)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoVerdict, err)
	}
	file, err := result.OpenFile(verdictName, os.O_RDONLY|openWithoutWaiting, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoVerdict, err)
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoVerdict, err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(named, opened) {
		return nil, fmt.Errorf("%w: it must be a regular file", ErrNoVerdict)
	}
	content, err := io.ReadAll(io.LimitReader(file, review.MaxReportBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoVerdict, err)
	}
	if len(content) > review.MaxReportBytes {
		return nil, fmt.Errorf("%w: it has more than %d bytes", ErrNoVerdict, review.MaxReportBytes)
	}
	return content, nil
}
