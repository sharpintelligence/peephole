package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	tokenCommand = "token"
	createAction = "create"
	listAction   = "list"
	revokeAction = "revoke"
	activeText   = "active"
	tabPadding   = 2
)

func newFlags(name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

func runToken(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	actions := map[string]func(context.Context, *store.Store, string, io.Writer, io.Writer) error{
		createAction: createToken, listAction: listTokens, revokeAction: revokeToken,
	}
	needs := fmt.Sprintf("%s needs %s %s <file> <name>, %s %s <file> or %s %s <file> <id>", tokenCommand, createAction, configFlag, listAction, configFlag, revokeAction, configFlag)
	if len(args) == 0 || actions[args[0]] == nil {
		return usageError(stderr, needs)
	}
	flags := newFlags(tokenCommand)
	path := flags.String(strings.TrimLeft(configFlag, "-"), "", "")
	wanted := 1
	if args[0] == listAction {
		wanted = 0
	}
	if flags.Parse(args[1:]) != nil || *path == "" || flags.NArg() != wanted {
		return usageError(stderr, needs)
	}
	return withDatabase(ctx, *path, stderr, func(database *store.Store) error {
		return actions[args[0]](ctx, database, flags.Arg(0), stdout, stderr)
	})
}

func withDatabase(ctx context.Context, configFile string, stderr io.Writer, act func(*store.Store) error) int {
	settings, _, err := config.Load(configFile)
	if err != nil {
		return failure(stderr, err)
	}
	database, err := openDatabase(ctx, settings)
	if err != nil {
		return failure(stderr, err)
	}
	defer database.Close()
	if err := act(database); err != nil {
		return failure(stderr, err)
	}
	return ExitSuccess
}

func openDatabase(ctx context.Context, settings *config.Config) (*store.Store, error) {
	databaseURL, err := os.ReadFile(filepath.Clean(settings.Database.URLFile))
	if err != nil {
		return nil, fmt.Errorf("read database URL: %w", err)
	}
	return store.Open(ctx, strings.TrimSpace(string(databaseURL)))
}

func createToken(ctx context.Context, database *store.Store, name string, stdout, stderr io.Writer) error {
	token, secret, err := database.CreateRunnerToken(ctx, name)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(stdout, secret); err != nil {
		return errors.Join(fmt.Errorf("write token: %w", err), database.RevokeToken(ctx, token.ID))
	}
	_, _ = fmt.Fprintf(stderr, "created runner token %d for %s; it cannot be shown again\n", token.ID, token.Name)
	return nil
}

func listTokens(ctx context.Context, database *store.Store, _ string, stdout, _ io.Writer) error {
	tokens, err := database.Tokens(ctx)
	if err != nil {
		return err
	}
	table := tabwriter.NewWriter(stdout, 0, 0, tabPadding, ' ', 0)
	_, _ = fmt.Fprintln(table, "ID\tKIND\tNAME\tCREATED\tREVOKED")
	for _, token := range tokens {
		revoked := activeText
		if token.RevokedAt != nil {
			revoked = token.RevokedAt.UTC().Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(table, "%d\t%s\t%s\t%s\t%s\n", token.ID, token.Kind, token.Name, token.CreatedAt.UTC().Format(time.RFC3339), revoked)
	}
	return table.Flush()
}

func revokeToken(ctx context.Context, database *store.Store, text string, stdout, _ io.Writer) error {
	id, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return store.ErrTokenUnknown
	}
	if err := database.RevokeToken(ctx, id); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "revoked token %d\n", id)
	return err
}
