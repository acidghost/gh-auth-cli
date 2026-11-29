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

type InstallationToken struct {
	AppID          int64     `json:"app_id"`
	InstallationID int64     `json:"installation_id"`
	AccessToken    string    `json:"token"`
	ExpiresAt      time.Time `json:"expires_at"`
}

func (token *InstallationToken) ValidFor(cfg *Config) bool {
	return token.AppID == cfg.AppID && token.InstallationID == cfg.InstallationID &&
		token.AccessToken != "" && strings.IndexFunc(token.AccessToken, unicode.IsSpace) == -1 && !token.ExpiresAt.IsZero()
}

func SetAppPrivateKey(profileID, privateKey string) error {
	if err := keyring.Set(keyringService, "app-private-key:"+profileID, privateKey); err != nil {
		return fmt.Errorf("store app private key in keyring: %w", err)
	}
	return nil
}

func GetAppPrivateKey(profileID string) (string, error) {
	value, err := keyring.Get(keyringService, "app-private-key:"+profileID)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrSecretNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read app private key from keyring: %w", err)
	}
	return value, nil
}

func SetInstallationToken(cfg *Config, token *InstallationToken) error {
	// #nosec G117 -- the token is serialized only into the OS keyring.
	data, err := json.Marshal(token)
	if err != nil {
		return fmt.Errorf("encode installation token: %w", err)
	}
	if err := keyring.Set(keyringService, "installation-token:"+cfg.ProfileID, string(data)); err != nil {
		return fmt.Errorf("store installation token in keyring: %w", err)
	}
	return nil
}

func GetInstallationToken(cfg *Config) (*InstallationToken, error) {
	value, err := keyring.Get(keyringService, "installation-token:"+cfg.ProfileID)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, ErrSecretNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read installation token from keyring: %w", err)
	}
	var token InstallationToken
	if err := json.Unmarshal([]byte(value), &token); err != nil || !token.ValidFor(cfg) {
		return nil, ErrSecretNotFound // Invalid or stale cache entries can be replaced by minting again.
	}
	return &token, nil
}

func DeleteInstallationToken(profileID string) error {
	return deleteInstallationSecret("installation token", "installation-token:"+profileID)
}

func DeleteAppPrivateKey(profileID string) error {
	return deleteInstallationSecret("app private key", "app-private-key:"+profileID)
}

func deleteInstallationSecret(label, account string) error {
	err := keyring.Delete(keyringService, account)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("delete %s from keyring: %w", label, err)
	}
	return nil
}
