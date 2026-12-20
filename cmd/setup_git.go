package cmd

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"

	"github.com/acidghost/gh-auth-cli/internal/lock"
	"github.com/acidghost/gh-auth-cli/internal/store"
	"github.com/spf13/cobra"
)

const (
	genericGitHelperKey   = "credential.helper"
	gitHubHelperKey       = "credential.https://github.com.helper"
	managedGitHelperStart = "!gh-auth-cli git-credential --type="
)

type setupGitOptions struct {
	file      string
	tokenType string
	remove    bool
}

func newSetupGitCommand() *cobra.Command {
	options := setupGitOptions{}
	command := &cobra.Command{
		Use:   "setup-git",
		Short: "Set up Git authentication for https://github.com",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if command.Flags().Changed("git-config") && options.file == "" {
				return errors.New("--git-config requires a path")
			}
			if command.Flags().Changed("type") {
				if options.remove {
					return errors.New("--type cannot be used with --remove")
				}
				if err := validateTokenType(options.tokenType); err != nil {
					return err
				}
			}
			return runSetupGit(command, options)
		},
	}
	command.Flags().StringVar(&options.file, "git-config", "", "write to this Git config file instead of the default global file")
	command.Flags().StringVar(&options.tokenType, "type", "", "access token type: user, installation, or oauth (selected automatically if only one is configured)")
	command.Flags().BoolVar(&options.remove, "remove", false, "remove the gh-auth-cli Git credential helper")
	return command
}

func runSetupGit(command *cobra.Command, options setupGitOptions) error {
	setupLock, err := lock.Acquire("setup-git")
	if err != nil {
		return err
	}
	defer setupLock.Close()
	ctx := command.Context()
	file := options.file
	if file != "" {
		file, err = filepath.Abs(file)
		if err != nil {
			return fmt.Errorf("resolve --git-config: %w", err)
		}
		if !options.remove {
			info, err := os.Stat(file)
			if err != nil {
				return fmt.Errorf("open --git-config: %w", err)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("--git-config path %q is not a regular file", file)
			}
		}
	}

	entries, err := globalGitHelpers(ctx)
	if err != nil {
		return err
	}
	installed, err := findManagedGitHelper(entries, file, options.remove)
	if err != nil {
		return err
	}
	if file == "" {
		file = installed
	} else if installed != "" && !sameGitConfigFile(file, installed) {
		return fmt.Errorf("gh-auth-cli is already set up in %q; run setup-git --remove before changing files", installed)
	}

	var current string
	if file != "" {
		current, err = readManagedGitHelper(ctx, file)
		if err != nil {
			return err
		}
	}
	if options.remove {
		if current == "" {
			fmt.Fprintln(command.OutOrStdout(), "gh-auth-cli Git helper is not set up.")
			return nil
		}
		if err := removeGitHelper(ctx, file, current); err != nil {
			return err
		}
		fmt.Fprintf(command.OutOrStdout(), "Removed gh-auth-cli Git helper from %s.\n", file)
		return nil
	}

	if current != "" {
		if _, err := checkGlobalGitHelperOrder(entries, file, current); err != nil {
			return err
		}
	} else {
		for _, entry := range entries {
			if isGitHubSpecificHelper(entry.key) {
				return fmt.Errorf("existing GitHub credential helper in %q; remove or move that setting before setup", entry.file)
			}
		}
	}
	tokenType := options.tokenType
	if tokenType == "" {
		tokenType = managedGitHelperType(current)
	}
	if tokenType == "" {
		tokenType, err = configuredGitTokenType()
		if err != nil {
			return err
		}
	}
	token, err := getAccessToken(ctx, tokenOptions{tokenType: tokenType, minValidity: defaultMinValidity, nonInteractive: true})
	if err != nil {
		return err
	}
	if err := validateGitPassword(token.value); err != nil {
		return err
	}

	wanted := managedGitHelperStart + tokenType
	switch {
	case current == "":
		file, err = installGitHelper(ctx, file, wanted)
	case current != wanted:
		err = writeGitHelper(ctx, file, "--fixed-value", "--replace-all", gitHubHelperKey, wanted, current)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(command.OutOrStdout(), "Git HTTPS authentication for github.com uses %s credentials (%s).\nUndo with gh-auth-cli setup-git --remove.\n", tokenType, file)
	return nil
}

func configuredGitTokenType() (string, error) {
	cfg, err := store.LoadConfig()
	if errors.Is(err, store.ErrNotConfigured) {
		return "", errors.New("no credentials configured; run `gh-auth-cli configure` first")
	}
	if err != nil {
		return "", err
	}
	var types []string
	if cfg.ClientID != "" {
		types = append(types, userTokenType)
	}
	if cfg.AppID != 0 {
		types = append(types, installationTokenType)
	}
	if cfg.OAuthApp != nil {
		types = append(types, oauthTokenType)
	}
	if len(types) != 1 {
		return "", fmt.Errorf("multiple credential types configured (%s); choose one with --type", strings.Join(types, ", "))
	}
	return types[0], nil
}

func installGitHelper(ctx context.Context, file, helper string) (string, error) {
	// Verify the reset's position before adding a helper that can return a token.
	if err := writeGitHelper(ctx, file, "--add", gitHubHelperKey, ""); err != nil {
		return "", err
	}
	entries, err := globalGitHelpers(ctx)
	var origin string
	if err == nil {
		origin, err = checkGlobalGitHelperOrder(entries, file, "")
	}
	if err == nil {
		file = origin
		err = writeGitHelper(ctx, file, "--add", gitHubHelperKey, helper)
	}
	if err != nil {
		return "", errors.Join(err, writeGitHelper(ctx, file, "--fixed-value", "--unset-all", gitHubHelperKey, ""))
	}
	return file, nil
}

func removeGitHelper(ctx context.Context, file, helper string) error {
	if err := writeGitHelper(ctx, file, "--fixed-value", "--unset-all", gitHubHelperKey, helper); err != nil {
		return err
	}
	return writeGitHelper(ctx, file, "--fixed-value", "--unset-all", gitHubHelperKey, "")
}

type gitHelperEntry struct {
	file  string
	key   string
	value string
}

func globalGitHelpers(ctx context.Context) ([]gitHelperEntry, error) {
	fields, err := queryGitConfig(ctx, "--includes", "--show-scope", "--show-origin", "--get-regexp", `^credential(\..*)?\.helper$`)
	if err != nil {
		return nil, err
	}
	if len(fields)%3 != 0 {
		return nil, errors.New("unexpected Git config output")
	}
	var entries []gitHelperEntry
	for i := 0; i < len(fields); i += 3 {
		if fields[i] != "global" {
			continue
		}
		file, ok := strings.CutPrefix(fields[i+1], "file:")
		if !ok || file == "" {
			return nil, errors.New("could not identify global Git config file")
		}
		key, value, _ := strings.Cut(fields[i+2], "\n")
		entries = append(entries, gitHelperEntry{file: file, key: key, value: value})
	}
	return entries, nil
}

func isGitHubSpecificHelper(key string) bool {
	if key == genericGitHelperKey {
		return false
	}
	pattern := strings.TrimSuffix(strings.TrimPrefix(key, "credential."), ".helper")
	u, err := url.Parse(pattern)
	if err != nil || u.Host == "" {
		return true // Don't assume an unfamiliar pattern can't apply.
	}
	if u.Scheme != "https" {
		return false
	}
	matched, err := path.Match(strings.ToLower(u.Hostname()), "github.com")
	return matched || err != nil
}

func sameGitConfigFile(a, b string) bool {
	if a == b {
		return true
	}
	aInfo, errA := os.Stat(a)
	bInfo, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(aInfo, bInfo)
}

func checkGlobalGitHelperOrder(entries []gitHelperEntry, file, helper string) (string, error) {
	var resetOrigin string
	foundHelper := false
	for _, entry := range entries {
		if entry.key == genericGitHelperKey && resetOrigin == "" {
			continue
		}
		if entry.key != genericGitHelperKey && !isGitHubSpecificHelper(entry.key) {
			continue
		}
		if entry.key == gitHubHelperKey && (file == "" || sameGitConfigFile(file, entry.file)) {
			switch {
			case resetOrigin == "" && entry.value == "":
				resetOrigin = entry.file
				continue
			case !foundHelper && resetOrigin != "" && helper != "" && entry.value == helper && sameGitConfigFile(resetOrigin, entry.file):
				foundHelper = true
				continue
			}
		}
		return "", fmt.Errorf("conflicting Git credential helper or ordering in %q; review its credential settings before setup", entry.file)
	}
	if resetOrigin == "" || (helper != "" && !foundHelper) {
		if file != "" {
			return "", fmt.Errorf("helper from %q is not loaded; include this file in global Git config first", file)
		}
		return "", errors.New("helper is not loaded from global Git config")
	}
	return resetOrigin, nil
}

func managedGitHelperType(value string) string {
	tokenType, ok := strings.CutPrefix(value, managedGitHelperStart)
	if ok && validateTokenType(tokenType) == nil {
		return tokenType
	}
	return ""
}

func findManagedGitHelper(entries []gitHelperEntry, file string, remove bool) (string, error) {
	var origin string
	for _, entry := range entries {
		if entry.key != gitHubHelperKey || managedGitHelperType(entry.value) == "" {
			continue
		}
		if file != "" && remove && !sameGitConfigFile(file, entry.file) {
			continue
		}
		if origin != "" && !sameGitConfigFile(origin, entry.file) {
			return "", errors.New("gh-auth-cli Git helper appears in several global config files; use setup-git --remove --git-config <file> to remove the unwanted copies")
		}
		origin = entry.file
	}
	return origin, nil
}

func readManagedGitHelper(ctx context.Context, file string) (string, error) {
	values, err := queryGitConfig(ctx, "--file", file, "--no-includes", "--get-all", gitHubHelperKey)
	if err != nil || len(values) == 0 {
		return "", err
	}
	if len(values) != 2 || values[0] != "" || managedGitHelperType(values[1]) == "" {
		return "", fmt.Errorf("GitHub credential helpers in %q do not match gh-auth-cli's setup; review them manually", file)
	}
	return values[1], nil
}

func gitConfigCommand(ctx context.Context, args ...string) *exec.Cmd {
	// #nosec G204 -- only git config is run, with fixed options and separate arguments.
	command := exec.CommandContext(ctx, "git", append([]string{"config", "--null"}, args...)...)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "GIT_CONFIG", "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR":
			continue
		}
		command.Env = append(command.Env, entry)
	}
	// Inspect user config without inheriting the repository that invoked setup.
	command.Env = append(command.Env, "GIT_DIR=/dev/null")
	return command
}

func queryGitConfig(ctx context.Context, args ...string) ([]string, error) {
	output, err := gitConfigCommand(ctx, args...).Output()
	if err != nil {
		var exit *exec.ExitError
		if len(output) == 0 && errors.As(err, &exit) && exit.ExitCode() == 1 {
			return nil, nil // No matches.
		}
		return nil, fmt.Errorf("read Git credential config: %w", err)
	}
	if len(output) == 0 {
		return nil, nil
	}
	data, ok := strings.CutSuffix(string(output), "\x00")
	if !ok {
		return nil, errors.New("unexpected Git config output")
	}
	return strings.Split(data, "\x00"), nil
}

func writeGitHelper(ctx context.Context, file string, args ...string) error {
	location := []string{"--global"}
	if file != "" {
		location = []string{"--file", file}
	}
	if err := gitConfigCommand(ctx, append(location, args...)...).Run(); err != nil {
		return fmt.Errorf("update Git credential config (%s): %w", strings.Join(location, " "), err)
	}
	return nil
}
