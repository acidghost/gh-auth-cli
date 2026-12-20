package cmd

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/acidghost/gh-auth-cli/internal/store"
	"golang.org/x/oauth2"
)

const (
	gitTestUserToken  = "fake-github-user-token"  // #nosec G101 -- fake test credential.
	gitTestOAuthToken = "fake-github-oauth-token" // #nosec G101 -- fake test credential.
)

func TestGitCredential(t *testing.T) {
	gitTestHome(t)
	const github = "protocol=https\nhost=github.com\n"
	check := func(input, want, wantErr string, args ...string) {
		t.Helper()
		out, err := invokeAuthCommand(context.Background(), input, append([]string{"git-credential"}, args...)...)
		if out != want || !authErrorMatches(err, wantErr) {
			t.Fatalf("%v: stdout = %q, err = %v; want %q, error substring %q", args, out, err, want, wantErr)
		}
	}
	// Out-of-scope requests must not even try to load our (currently absent) config.
	for _, input := range []string{
		"protocol=http\nhost=github.com\n",
		"protocol=https\nhost=github.com.example\n",
		"protocol=https\nhost=github.com:8443\n",
	} {
		check(input, "", "", "get")
	}
	check(github+"host=elsewhere\n", "", "duplicate", "get")
	check(github+strings.Repeat("a", gitCredentialLineLimit)+"\n", "", "could not read", "get")

	cfg := saveGitTestUser(t)
	check(github+"wwwauth[]=Basic\n\nignored", "username=x-access-token\npassword="+gitTestUserToken+"\n\n", "", "get")
	check("protocol=https\nhost=GitHub.com:443\nusername=Octocat", "username=Octocat\npassword="+gitTestUserToken+"\n\n", "", "get")
	check(github+"username=another-user\n", "", "", "get")
	check(github+"password=unrelated\n", "", "", "store")
	check(github+"password="+gitTestUserToken+"\n", "", "", "erase")
	check(github, "username=x-access-token\npassword="+gitTestUserToken+"\n\n", "", "get")
	if err := store.SetToken(cfg.ProfileID, &store.StoredToken{Version: 1, UserID: 42, AccessToken: "not-a-token\nquit=1"}); err != nil {
		t.Fatal(err)
	}
	check(github, "", "cannot be used", "get")
}

func TestGitCredentialRefreshFailure(t *testing.T) {
	gitTestHome(t)
	cfg := saveGitTestUser(t)
	const secret = "fake-refresh-secret" // #nosec G101 -- fake test credential.
	if err := store.SetClientSecret(cfg.ProfileID, "fake-client-secret"); err != nil {
		t.Fatal(err)
	}
	token := &store.StoredToken{Version: 1, UserID: 42, AccessToken: gitTestUserToken, RefreshToken: secret, AccessExpiresAt: time.Now().Add(-time.Hour)}
	if err := store.SetToken(cfg.ProfileID, token); err != nil {
		t.Fatal(err)
	}
	// oauth2.RetrieveError includes the body. The helper must never surface it.
	client := &http.Client{Transport: testTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader(secret))}, nil
	})}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, client)
	out, err := invokeAuthCommand(ctx, "protocol=https\nhost=github.com\n", "git-credential", "get")
	if out != "" || !authErrorMatches(err, "HTTP 400") || strings.Contains(err.Error(), secret) {
		t.Fatalf("stdout = %q, err = %v; want a redacted refresh failure", out, err)
	}
}
