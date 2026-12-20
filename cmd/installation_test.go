package cmd

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/acidghost/gh-auth-cli/internal/store"
	"github.com/zalando/go-keyring"
	"golang.org/x/oauth2"
)

func TestInstallationCredentials(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	keyring.MockInit()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	const installationToken = "ghs_example_installation_token" // #nosec G101 -- fake credential for the test.
	var requests int
	lifetime := time.Hour
	client := &http.Client{Transport: testTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		if req.Method != http.MethodPost || req.URL.String() != "https://api.github.com/app/installations/67890/access_tokens" {
			t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
		}
		if req.Header.Get("Accept") != "application/vnd.github+json" || req.Header.Get("X-GitHub-Api-Version") == "" {
			t.Fatal("missing GitHub API headers")
		}
		checkAppJWT(t, &key.PublicKey, req.Header.Get("Authorization"))
		body := fmt.Sprintf(`{"token":%q,"expires_at":%q}`, installationToken, time.Now().Add(lifetime).UTC().Format(time.RFC3339))
		return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, client)
	check := func(input, want, wantErr string, args ...string) {
		t.Helper()
		stdout, err := invokeAuthCommand(ctx, input, args...)
		if stdout != want || !authErrorMatches(err, wantErr) {
			t.Fatalf("%v: stdout = %q, err = %v; want %q, error substring %q", args, stdout, err, want, wantErr)
		}
	}
	configure := []string{"configure", "--app-id", "12345", "--installation-id", "67890", "--private-key-stdin"}
	check(privatePEM, "", "must be positive", "configure", "--app-id", "12345", "--private-key-stdin")
	check("not a key", "", "RSA private key", configure...)
	check(privatePEM, "", "", configure...)
	check("", "", "configure --client-id", "login")
	check("", "", "configure --client-id", "token")
	check("", "", "invalid --format", "token", "--type", "installation", "--format", "unknown")
	if requests != 0 {
		t.Fatal("invalid output format should not mint a token")
	}
	check("", "x-access-token:"+installationToken+"\n", "", "token", "--type", "installation", "--format", "basic-auth")
	check("", installationToken+"\n", "", "token", "--type", "installation", "--non-interactive")
	check("protocol=https\nhost=github.com\n", "username=x-access-token\npassword="+installationToken+"\n\n", "", "git-credential", "--type", "installation", "get")
	if requests != 1 {
		t.Fatalf("mint requests = %d, want 1", requests)
	}

	const clientSecret = "oauth-client-secret-example" // #nosec G101 -- fake credential for the test.
	check(clientSecret, "", "", "configure", "--client-id", "Iv1.example", "--client-secret-stdin")
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.ActiveUserID, cfg.ActiveLogin = 42, "octocat"
	const userToken = "ghu_example_user_token"
	if err := store.SetToken(cfg.ProfileID, &store.StoredToken{Version: 1, UserID: 42, Login: "octocat", AccessToken: userToken}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	check("", userToken+"\n", "", "token")
	check("", userToken+"\n", "", "token", "--type", "user", "--format", "raw")
	check("", "x-access-token:"+userToken+"\n", "", "token", "--format", "basic-auth")
	status, err := invokeAuthCommand(ctx, "", "status")
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"octocat", "12345", "67890", "Installation token expiry:"} {
		if !strings.Contains(status, value) {
			t.Fatalf("status missing %q: %q", value, status)
		}
	}
	path, err := store.ConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	// #nosec G304 -- test configuration uses a temporary user config directory.
	config, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"PRIVATE KEY", clientSecret, userToken, installationToken} {
		if strings.Contains(status, secret) || bytes.Contains(config, []byte(secret)) {
			t.Fatal("status or config contains a secret")
		}
	}

	cached, err := store.GetInstallationToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cached.ExpiresAt = time.Now().Add(2 * time.Minute)
	if err := store.SetInstallationToken(cfg, cached); err != nil {
		t.Fatal(err)
	}
	lifetime = time.Minute
	check("", "", "does not meet", "token", "--type", "installation")
	lifetime = time.Hour
	check("", installationToken+"\n", "", "token", "--type", "installation")
	if requests != 3 {
		t.Fatalf("mint requests = %d, want 3", requests)
	}

	check("", "", "", "logout", "--type", "installation")
	check("", "", "private key", "token", "--type", "installation")
	check("", userToken+"\n", "", "token")
	keyPath := filepath.Join(home, "app.pem")
	if err := os.WriteFile(keyPath, []byte(privatePEM), 0o600); err != nil {
		t.Fatal(err)
	}
	check(clientSecret, "", "", "configure", "--client-secret-stdin", "--private-key-file", keyPath)
	check("", userToken+"\n", "", "token")
	check("", installationToken+"\n", "", "token", "--type", "installation")
	check("", "", "", "logout")
	check("", "", "not authenticated", "token")
	check("", installationToken+"\n", "", "token", "--type", "installation")
	check("", "", "", "logout", "--all")
	check("", "", "configure --app-id", "token", "--type", "installation")
	if _, err := store.GetClientSecret(cfg.ProfileID); err != store.ErrSecretNotFound {
		t.Fatalf("client secret not cleared: %v", err)
	}
	if _, err := store.GetAppPrivateKey(cfg.ProfileID); err != store.ErrSecretNotFound {
		t.Fatalf("private key not cleared: %v", err)
	}
	if _, err := store.GetInstallationToken(cfg); err != store.ErrSecretNotFound {
		t.Fatalf("installation token not cleared: %v", err)
	}
}

func checkAppJWT(t *testing.T, key *rsa.PublicKey, authorization string) {
	t.Helper()
	jwt, ok := strings.CutPrefix(authorization, "Bearer ")
	parts := strings.Split(jwt, ".")
	if !ok || len(parts) != 3 {
		t.Fatal("missing or invalid bearer JWT")
	}
	decode := func(part string) []byte {
		t.Helper()
		data, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var header struct{ Alg string }
	if err := json.Unmarshal(decode(parts[0]), &header); err != nil || header.Alg != "RS256" {
		t.Fatalf("unexpected JWT algorithm: %q (%v)", header.Alg, err)
	}
	var claims struct {
		Iss string
		Iat int64
		Exp int64
	}
	if err := json.Unmarshal(decode(parts[1]), &claims); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if claims.Iss != "12345" || claims.Iat >= now || claims.Exp <= now || claims.Exp > now+600 {
		t.Fatalf("unexpected JWT claims: %+v", claims)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], decode(parts[2])); err != nil {
		t.Fatal(err)
	}
}

func invokeAuthCommand(ctx context.Context, input string, args ...string) (string, error) {
	var stdout bytes.Buffer
	root := NewRootCommand(BuildInfo{})
	root.SetIn(strings.NewReader(input))
	root.SetOut(&stdout)
	root.SetErr(io.Discard)
	root.SetArgs(args)
	err := root.ExecuteContext(ctx)
	return stdout.String(), err
}

func authErrorMatches(err error, want string) bool {
	if want == "" {
		return err == nil
	}
	return err != nil && strings.Contains(err.Error(), want)
}

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
