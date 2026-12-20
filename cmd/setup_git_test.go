package cmd

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/acidghost/gh-auth-cli/internal/store"
	"github.com/zalando/go-keyring"
)

func TestSetupGit(t *testing.T) {
	home := gitTestHome(t)
	global := filepath.Join(home, ".gitconfig")
	private := filepath.Join(home, ".gitconfig.private")
	before := "[credential]\n\thelper = store\n[include]\n\tpath = .gitconfig.private\n"
	writeGitTestFile(t, global, before, 0o600)
	writeGitTestFile(t, private, "[user]\n\tname = Octocat\n", 0o600)

	cfg := saveGitTestUser(t)
	checkSetupGit(t, "uses user credentials", "", "--git-config", private)
	checkSetupGit(t, "uses user credentials", "")
	if got := gitTestCommand(t, "", "config", "--file", private, "--get-all", gitHubHelperKey); got != "\n"+managedGitHelperStart+"user\n" {
		t.Fatalf("expected one helper pair in private file, got %q", got)
	}
	// Git invokes a test shim for gh-auth-cli so the helper subprocess has a fake keyring.
	gitCredentialTestShim(t)
	request := "url=https://github.com/acme/private\n\n"
	credential := gitTestCommand(t, request, "credential", "fill")
	if !strings.Contains(credential, "username=x-access-token\npassword="+gitTestUserToken+"\n") {
		t.Fatalf("Git returned an unexpected credential: %q", credential)
	}
	for _, op := range []string{"approve", "reject"} {
		if got := gitTestCommand(t, credential+"\n", "credential", op); got != "" {
			t.Fatalf("Git credential %s wrote %q", op, got)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".git-credentials")); !os.IsNotExist(err) {
		t.Fatalf("the inherited store helper should not receive GitHub credentials: %v", err)
	}

	cfg.OAuthApp = &store.OAuthAppConfig{ClientID: "test-oauth", CallbackURL: cfg.CallbackURL, Scopes: []string{"repo"}}
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	checkSetupGit(t, "", "login --type oauth", "--type", "oauth")
	if err := store.SetOAuthAppToken(cfg, &store.OAuthAppToken{ClientID: "test-oauth", UserID: 42, Login: "octocat", AccessToken: gitTestOAuthToken}); err != nil {
		t.Fatal(err)
	}
	checkSetupGit(t, "uses oauth credentials", "", "--type", "oauth")
	out, err := invokeAuthCommand(context.Background(), "protocol=https\nhost=github.com\n", "git-credential", "--type", "oauth", "get")
	if err != nil || out != "username=x-access-token\npassword="+gitTestOAuthToken+"\n\n" {
		t.Fatalf("unexpected OAuth Git response: %q, %v", out, err)
	}
	if err := store.DeleteConfig(); err != nil {
		t.Fatal(err)
	}
	checkSetupGit(t, "Removed", "", "--remove")
	checkSetupGit(t, "not set up", "", "--remove", "--git-config", private)

	if got := gitTestCommand(t, "", "config", "--file", private, "--list"); got != "user.name=Octocat\n" {
		t.Fatalf("removal affected unrelated private config: %q", got)
	}
	// #nosec G304 -- fixed filename beneath a temporary test home.
	if got, err := os.ReadFile(global); err != nil || string(got) != before {
		t.Fatalf("global config changed: %q, %v", got, err)
	}
}

func TestSetupGitConflicts(t *testing.T) {
	home := gitTestHome(t)
	global := filepath.Join(home, ".gitconfig")
	private := filepath.Join(home, ".gitconfig.private")
	writeGitTestFile(t, global, "[include]\n\tpath = .gitconfig.private\n[credential]\n\thelper = store\n", 0o600)
	writeGitTestFile(t, private, "[user]\n\tname = Octocat\n", 0o600)
	cfg := saveGitTestUser(t)
	checkSetupGit(t, "", "ordering", "--git-config", private)
	if got := gitTestCommand(t, "", "config", "--file", private, "--list"); got != "user.name=Octocat\n" {
		t.Fatalf("failed setup left a credential setting behind: %q", got)
	}
	gitTestCommand(t, "", "config", "--file", private, "--add", gitHubHelperKey, "other-helper")
	checkSetupGit(t, "", "do not match", "--git-config", private)
	if got := gitTestCommand(t, "", "config", "--file", private, "--get-all", gitHubHelperKey); got != "other-helper\n" {
		t.Fatalf("conflicting helper changed: %q", got)
	}
	cfg.AppID, cfg.InstallationID = 123, 456
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	gitTestCommand(t, "", "config", "--file", private, "--unset-all", gitHubHelperKey)
	checkSetupGit(t, "", "multiple credential types configured (user, installation)")
}

func TestSetupGitDefaultOrigin(t *testing.T) {
	home := gitTestHome(t)
	// Test the real default rather than an environment override.
	if err := os.Unsetenv("GIT_CONFIG_GLOBAL"); err != nil {
		t.Fatal(err)
	}
	xdg := filepath.Join(home, "git", "config")
	if err := os.Mkdir(filepath.Dir(xdg), 0o700); err != nil {
		t.Fatal(err)
	}
	writeGitTestFile(t, xdg, "", 0o600)
	saveGitTestUser(t)
	checkSetupGit(t, xdg, "")
	global := filepath.Join(home, ".gitconfig")
	writeGitTestFile(t, global, "[user]\n\tname = Octocat\n", 0o600)
	checkSetupGit(t, xdg, "", "--remove")
	if got := gitTestCommand(t, "", "config", "--file", xdg, "--list"); got != "" {
		t.Fatalf("helper remains in original config: %q", got)
	}
}

func gitTestHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(home, ".gitconfig"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_TERMINAL_PROMPT", "0")
	keyring.MockInit()
	return home
}

func saveGitTestUser(t *testing.T) *store.Config {
	t.Helper()
	cfg, err := store.DefaultConfig("Iv1.example", "http://127.0.0.1:17836/callback")
	if err != nil {
		t.Fatal(err)
	}
	cfg.ActiveUserID, cfg.ActiveLogin = 42, "octocat"
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	setGitTestUserToken(t, cfg)
	return cfg
}

func setGitTestUserToken(t *testing.T, cfg *store.Config) {
	t.Helper()
	if err := store.SetToken(cfg.ProfileID, &store.StoredToken{Version: 1, UserID: 42, Login: "octocat", AccessToken: gitTestUserToken}); err != nil {
		t.Fatal(err)
	}
}

func checkSetupGit(t *testing.T, wantOut, wantErr string, flags ...string) {
	t.Helper()
	out, err := invokeAuthCommand(context.Background(), "", append([]string{"setup-git"}, flags...)...)
	if (wantOut == "" && out != "") || !strings.Contains(out, wantOut) || !authErrorMatches(err, wantErr) {
		t.Fatalf("setup-git %v: stdout = %q, err = %v; want output substring %q and error substring %q", flags, out, err, wantOut, wantErr)
	}
}

func gitTestCommand(t *testing.T, input string, args ...string) string {
	t.Helper()
	// #nosec G204 -- invokes Git with controlled test arguments.
	cmd := exec.CommandContext(context.Background(), "git", args...)
	cmd.Dir = os.Getenv("HOME")
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return string(out)
}

func writeGitTestFile(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

func gitCredentialTestShim(t *testing.T) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	t.Setenv("GH_AUTH_CLI_GIT_TEST_BINARY", binary)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeGitTestFile(t, filepath.Join(binDir, "gh-auth-cli"), `#!/bin/sh
exec "$GH_AUTH_CLI_GIT_TEST_BINARY" -test.run='^TestGitCredentialProcess$' -- "$@"
`, 0o700)
}

func TestGitCredentialProcess(t *testing.T) {
	if os.Getenv("GH_AUTH_CLI_GIT_TEST_BINARY") == "" {
		return
	}
	keyring.MockInit()
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	setGitTestUserToken(t, cfg)
	root := NewRootCommand(BuildInfo{})
	root.SetArgs(os.Args[3:]) // Executable, test filter, --, then the actual command.
	root.SetIn(os.Stdin)
	root.SetOut(os.Stdout)
	root.SetErr(os.Stderr)
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0) // Don't print the Go test harness's PASS line to Git.
}
