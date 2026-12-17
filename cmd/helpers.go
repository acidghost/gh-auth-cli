package cmd

import (
	"errors"
	"fmt"

	"github.com/acidghost/gh-auth-cli/internal/store"
)

const (
	userTokenType         = "user"
	installationTokenType = "installation"
	oauthTokenType        = "oauth"
)

func validateTokenType(value string) error {
	if value != userTokenType && value != installationTokenType && value != oauthTokenType {
		return fmt.Errorf("invalid --type %q: expected user, installation, or oauth", value)
	}
	return nil
}

func loadUserConfig() (*store.Config, error) {
	cfg, err := store.LoadConfig()
	if errors.Is(err, store.ErrNotConfigured) || (err == nil && cfg.ClientID == "") {
		return nil, errors.New("user authentication not configured; run `gh-auth-cli configure --client-id <id>`")
	}
	return cfg, err
}
