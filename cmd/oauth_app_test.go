package cmd

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/acidghost/gh-auth-cli/internal/store"
	"github.com/zalando/go-keyring"
	"golang.org/x/oauth2"
)

func TestOAuthAppCapture(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	keyring.MockInit()
	client := &http.Client{Transport: testTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("OAuth capture must not contact GitHub")
		return nil, nil
	})}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, client)
	check := func(input, want, wantErr string, args ...string) {
		t.Helper()
		out, err := invokeAuthCommand(ctx, input, args...)
		if out != want || !authErrorMatches(err, wantErr) {
			t.Fatalf("%v: stdout = %q, err = %v; want %q, error substring %q", args, out, err, want, wantErr)
		}
	}
	const oauthID = "example-oauth-id"
	const oauthSecret = "example-secret"           // #nosec G101 -- fake test credential.
	const oauthToken = "gho_example_capture_token" // #nosec G101 -- fake test credential.
	const userToken = "ghu_example_capture_token"  // #nosec G101 -- fake test credential.
	check("app-secret-example", "", "", "configure", "--client-id", "Iv1.example", "--client-secret-stdin")
	cfg, err := store.LoadConfig()
	if err != nil || cfg.Version != 1 {
		t.Fatalf("expected a v1 GitHub App config, got %v, %v", cfg, err)
	}
	cfg.ActiveUserID, cfg.ActiveLogin = 42, "octocat"
	if err := store.SetToken(cfg.ProfileID, &store.StoredToken{Version: 1, AccessToken: userToken, UserID: 42, Login: "octocat"}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	check(oauthSecret, "", "", "configure", "--type", "oauth", "--client-id", oauthID, "--client-secret-stdin")
	check("", "", "login --type oauth", "token", "--type", "oauth")
	cfg, err = store.LoadConfig()
	if err != nil || cfg.Version != 2 {
		t.Fatalf("expected a v2 mixed config, got %v, %v", cfg, err)
	}
	token := &store.OAuthAppToken{ClientID: oauthID, AccessToken: oauthToken, UserID: 42, Login: "octocat"}
	if err := store.SetOAuthAppToken(cfg, token); err != nil {
		t.Fatal(err)
	}
	check("", userToken+"\n", "", "token")
	check("", oauthToken+"\n", "", "token", "--type", "oauth", "--non-interactive")
	check("", "x-access-token:"+oauthToken+"\n", "", "token", "--type", "oauth", "--format", "basic-auth")
	status, err := invokeAuthCommand(ctx, "", "status")
	if err != nil || !strings.Contains(status, "OAuth App access expiry: not reported") || strings.Contains(status, oauthToken) {
		t.Fatalf("unexpected OAuth App status: %q, %v", status, err)
	}

	token.ExpiresAt = time.Now().Add(2 * time.Minute)
	if err := store.SetOAuthAppToken(cfg, token); err != nil {
		t.Fatal(err)
	}
	check("", "", "does not meet --min-validity", "token", "--type", "oauth")
	check("", "", "", "logout", "--type", "oauth")
	check("", "", "login --type oauth", "token", "--type", "oauth")
	check("", userToken+"\n", "", "token")
	if got, err := store.GetOAuthAppClientSecret(cfg.ProfileID); err != nil || got != oauthSecret {
		t.Fatal("selective logout must keep the OAuth client secret")
	}
	check("", "", "", "logout", "--all")
	if _, err := store.GetOAuthAppClientSecret(cfg.ProfileID); err != store.ErrSecretNotFound {
		t.Fatalf("OAuth App client secret not removed: %v", err)
	}
}
