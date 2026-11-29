package auth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/acidghost/gh-auth-cli/internal/store"
	"golang.org/x/oauth2"
)

func ParseAppPrivateKey(value string) (*rsa.PrivateKey, error) {
	block, rest := pem.Decode([]byte(strings.TrimSpace(value)))
	invalid := errors.New("expected a PEM-encoded, unencrypted RSA private key of at least 2048 bits")
	if block == nil || len(block.Headers) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, invalid
	}
	var key *rsa.PrivateKey
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		key, _ = parsed.(*rsa.PrivateKey)
	}
	if err != nil || key == nil || key.N.BitLen() < 2048 {
		return nil, invalid
	}
	return key, nil
}

func MintInstallationToken(ctx context.Context, cfg *store.Config, privateKey string) (*store.InstallationToken, error) {
	key, err := ParseAppPrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	jwt, err := signAppJWT(key, cfg.AppID, time.Now())
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	endpoint := fmt.Sprintf("https://api.github.com/app/installations/%d/access_tokens", cfg.InstallationID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create GitHub installation token request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "gh-auth-cli")
	client := *oauth2.NewClient(ctx, nil)
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mint GitHub installation token: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("mint GitHub installation token for installation %d: GitHub returned HTTP %d", cfg.InstallationID, response.StatusCode)
	}
	var result struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	// The response also contains repository metadata, which the CLI does not use.
	if err := json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&result); err != nil {
		return nil, errors.New("decode GitHub installation token: invalid response")
	}
	token := &store.InstallationToken{
		AppID:          cfg.AppID,
		InstallationID: cfg.InstallationID,
		AccessToken:    result.Token,
		ExpiresAt:      result.ExpiresAt,
	}
	if !token.ValidFor(cfg) {
		return nil, errors.New("GitHub returned an invalid installation token or expiry")
	}
	return token, nil
}

func signAppJWT(key *rsa.PrivateKey, appID int64, now time.Time) (string, error) {
	const header = `{"alg":"RS256","typ":"JWT"}`
	// GitHub recommends backdating iat to allow for clock skew and caps exp at ten minutes.
	claims := fmt.Sprintf(`{"iss":%q,"iat":%d,"exp":%d}`,
		strconv.FormatInt(appID, 10), now.Add(-time.Minute).Unix(), now.Add(9*time.Minute).Unix())
	encoding := base64.RawURLEncoding
	message := encoding.EncodeToString([]byte(header)) + "." + encoding.EncodeToString([]byte(claims))
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign GitHub App JWT: %w", err)
	}
	return message + "." + encoding.EncodeToString(signature), nil
}

func InstallationTokenUsable(token *store.InstallationToken, minValidity time.Duration) bool {
	return time.Until(token.ExpiresAt.Add(-tokenExpiryBuffer)) > minValidity
}
