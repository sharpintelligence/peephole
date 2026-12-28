package cli

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	checksumLogCommand = "checksum-log"
	showAction         = "show"
	setAsideAction     = "set-aside"
	layoutOfText       = "\n\t"
)

func runChecksumLog(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	actions := map[string]func(context.Context, *store.Store, string, io.Writer) error{showAction: showChecksumLog, setAsideAction: setChecksumLogAside}
	needs := fmt.Sprintf("%s needs %s %s <file> or %s %s <file> <key>", checksumLogCommand, showAction, configFlag, setAsideAction, configFlag)
	if len(args) == 0 || actions[args[0]] == nil {
		return usageError(stderr, needs)
	}
	flags := newFlags(checksumLogCommand)
	path := flags.String(strings.TrimLeft(configFlag, "-"), "", "")
	wanted := 0
	if args[0] == setAsideAction {
		wanted = 1
	}
	if flags.Parse(args[1:]) != nil || *path == "" || flags.NArg() != wanted {
		return usageError(stderr, needs)
	}
	return withDatabase(ctx, *path, stderr, func(database *store.Store) error {
		return actions[args[0]](ctx, database, flags.Arg(0), stdout)
	})
}

func showChecksumLog(ctx context.Context, database *store.Store, _ string, stdout io.Writer) error {
	heads, err := database.LogHeads(ctx)
	if err != nil {
		return err
	}
	forks, err := database.LogForks(ctx)
	if err != nil {
		return err
	}
	var text strings.Builder
	if len(heads)+len(forks) == 0 {
		text.WriteString("nothing is saved about the Go checksum database\n")
	}
	for _, head := range heads {
		_, _ = fmt.Fprintf(&text, "key: %s\nsaved at: %s\ntree: %s\n\n%s\n", printable(head.Verifier, ""), timeText(head.SavedAt), describeTree(head.Head), printable(string(head.Head), layoutOfText))
	}
	for _, fork := range forks {
		_, _ = fmt.Fprintf(&text, "%s for key: %s\nseen at: %s\n\n%s\n\n", printable(fork.Kind, ""), printable(fork.Verifier, ""), timeText(fork.SeenAt), printable(fork.Evidence, layoutOfText))
	}
	_, err = io.WriteString(stdout, text.String())
	return err
}

func setChecksumLogAside(ctx context.Context, database *store.Store, key string, stdout io.Writer) error {
	aside, err := database.SetLogHeadAside(ctx, key, time.Now())
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "the saved state of %s and its records are now named %q\nthe next answer of the checksum database is trusted without anything to compare it with\n", printable(key, ""), aside)
	return err
}

func timeText(moment time.Time) string { return moment.UTC().Format(time.RFC3339) }

func describeTree(head []byte) string {
	tree, err := tlog.ParseTree(head)
	if err != nil {
		return "unreadable"
	}
	return fmt.Sprintf("%d records, hash %s", tree.N, tree.Hash)
}

// printable escapes whatever could change what a terminal shows, except for
// the characters in allowed.
func printable(text, allowed string) string {
	var safe strings.Builder
	for index := 0; index < len(text); {
		character, size := utf8.DecodeRuneInString(text[index:])
		part := text[index : index+size]
		index += size
		if character == utf8.RuneError && size == 1 || !unicode.IsPrint(character) && !strings.ContainsRune(allowed, character) {
			part = strings.Trim(strconv.Quote(part), `"`)
		}
		safe.WriteString(part)
	}
	return safe.String()
}
