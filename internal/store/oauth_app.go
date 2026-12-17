package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/zalando/go-keyring"
)

const (
	oauthAppSecretPrefix = "oauth-app-secret:" // #nosec G101 -- keyring account prefix, not a credential.
	oauthAppTokenPrefix  = "oauth-app-token:"  // #nosec G101 -- keyring account prefix, not a credential.
)

type OAuthAppConfig struct {
	ClientID    string   `json:"client_id"`
	CallbackURL string   `json:"callback_url"`
	Scopes      []string `json:"scopes"`
}

func ValidateOAuthScopes(scopes []string) error {
	if len(scopes) == 0 {
		return errors.New("at least one OAuth scope is required")
	}
	for _, scope := range scopes {
		if scope == "" || strings.ContainsRune(scope, ',') || strings.IndexFunc(scope, unicode.IsSpace) >= 0 {
			return errors.New("invalid OAuth scope; pass one named scope per --scope flag")
		}
	}
	return nil
}

type OAuthAppToken struct {
	ClientID    string    `json:"client_id"`
	AccessToken string    `json:"access_token"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	UserID      int64     `json:"user_id"`
	Login       string    `json:"login"`
}

func (token *OAuthAppToken) validFor(cfg *Config) bool {
	return cfg.OAuthApp != nil && token.ClientID == cfg.OAuthApp.ClientID && token.UserID > 0 && token.Login != "" &&
		token.AccessToken != "" && strings.IndexFunc(token.AccessToken, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) == -1
}

func SetOAuthAppToken(cfg *Config, token *OAuthAppToken) error {
	if !token.validFor(cfg) {
		return errors.New("GitHub returned an invalid OAuth App token or identity")
	}
	// #nosec G117 -- the token is serialized only into the OS keyring.
	data, err := json.Marshal(token)
	if err != nil {
		return fmt.Errorf("encode OAuth App token: %w", err)
	}
	if err := keyring.Set(keyringService, oauthAppTokenPrefix+cfg.ProfileID, string(data)); err != nil {
		return fmt.Errorf("store OAuth App token in keyring: %w", err)
	}
	return nil
}

func GetOAuthAppToken(cfg *Config) (*OAuthAppToken, error) {
	data, err := keyring.Get(keyringService, oauthAppTokenPrefix+cfg.ProfileID)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, ErrSecretNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read OAuth App token from keyring: %w", err)
	}
	var token OAuthAppToken
	if err := json.Unmarshal([]byte(data), &token); err != nil || !token.validFor(cfg) {
		return nil, ErrSecretNotFound
	}
	return &token, nil
}

func SetOAuthAppClientSecret(profileID, secret string) error {
	if err := keyring.Set(keyringService, oauthAppSecretPrefix+profileID, secret); err != nil {
		return fmt.Errorf("store OAuth App client secret in keyring: %w", err)
	}
	return nil
}

func GetOAuthAppClientSecret(profileID string) (string, error) {
	secret, err := keyring.Get(keyringService, oauthAppSecretPrefix+profileID)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrSecretNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read OAuth App client secret from keyring: %w", err)
	}
	return secret, nil
}

func DeleteOAuthAppClientSecret(profileID string) error {
	return deleteKeyringSecret("OAuth App client secret", oauthAppSecretPrefix+profileID)
}

func DeleteOAuthAppToken(profileID string) error {
	return deleteKeyringSecret("OAuth App token", oauthAppTokenPrefix+profileID)
}
