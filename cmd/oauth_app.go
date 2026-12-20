package cmd

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/acidghost/gh-auth-cli/internal/auth"
	"github.com/acidghost/gh-auth-cli/internal/lock"
	"github.com/acidghost/gh-auth-cli/internal/store"
	"github.com/spf13/cobra"
)

const oauthAppLockName = "oauth-app"

func configureOAuthApp(command *cobra.Command, options configureOptions) error {
	oauthLock, err := lock.Acquire(oauthAppLockName)
	if err != nil {
		return err
	}
	defer oauthLock.Close()
	configLock, err := lock.Acquire(configLockName)
	if err != nil {
		return err
	}
	defer configLock.Close()

	cfg, err := loadOrCreateConfig()
	if err != nil {
		return err
	}
	var currentID string
	scopes := []string{"read:user"}
	if cfg.OAuthApp != nil {
		currentID = cfg.OAuthApp.ClientID
		scopes = cfg.OAuthApp.Scopes
		if !command.Flags().Changed("callback-url") {
			options.callbackURL = cfg.OAuthApp.CallbackURL
		}
	}
	if command.Flags().Changed("scope") {
		scopes = options.scopes
		if err := store.ValidateOAuthScopes(scopes); err != nil {
			return err
		}
		slices.Sort(scopes)
		scopes = slices.Compact(scopes)
	}
	if err := auth.ValidateCallbackURL(options.callbackURL); err != nil {
		return err
	}
	clientID, err := readClientID(command, options, currentID, "GitHub OAuth App")
	if err != nil {
		return err
	}
	if cfg.OAuthApp != nil && (clientID != currentID || !slices.Equal(cfg.OAuthApp.Scopes, scopes)) {
		_, err := store.GetOAuthAppToken(cfg)
		switch {
		case err == nil:
			return errors.New("cannot change OAuth App client ID or scopes while signed in; run `gh-auth-cli logout --type oauth` first")
		case !errors.Is(err, store.ErrSecretNotFound):
			return err
		}
	}
	secret, err := readClientSecret(command.InOrStdin(), command.ErrOrStderr(), options.secretStdin, "GitHub OAuth App")
	if err != nil {
		return err
	}
	if currentID != "" && currentID != clientID {
		if err := store.DeleteOAuthAppClientSecret(cfg.ProfileID); err != nil {
			return err
		}
	}
	cfg.OAuthApp = &store.OAuthAppConfig{ClientID: clientID, CallbackURL: options.callbackURL, Scopes: scopes}
	// Save the profile ID first so a failed keyring write can be retried without orphaning credentials.
	if err := store.SaveConfig(cfg); err != nil {
		return err
	}
	if err := store.SetOAuthAppClientSecret(cfg.ProfileID, secret); err != nil {
		return err
	}
	fmt.Fprintln(command.ErrOrStderr(), "GitHub OAuth App configuration saved; run `gh-auth-cli login --type oauth` to authorize it.")
	return nil
}

func loadOAuthAppConfig() (*store.Config, error) {
	cfg, err := store.LoadConfig()
	if errors.Is(err, store.ErrNotConfigured) || (err == nil && cfg.OAuthApp == nil) {
		return nil, errors.New("OAuth App not configured; run `gh-auth-cli configure --type oauth --client-id <id>`")
	}
	return cfg, err
}

func runOAuthAppLogin(command *cobra.Command) error {
	// Credential writers wait for login, but status and capture only read the existing token.
	oauthLock, err := lock.Acquire(oauthAppLockName)
	if err != nil {
		return err
	}
	defer oauthLock.Close()
	cfg, err := loadOAuthAppConfig()
	if err != nil {
		return err
	}
	secret, err := store.GetOAuthAppClientSecret(cfg.ProfileID)
	if errors.Is(err, store.ErrSecretNotFound) {
		return errors.New("OAuth App client secret not found; run `gh-auth-cli configure --type oauth`")
	}
	if err != nil {
		return err
	}
	token, err := auth.LoginOAuthApp(command.Context(), cfg.OAuthApp, secret, command.ErrOrStderr())
	if err != nil {
		return err
	}
	if err := store.SetOAuthAppToken(cfg, token); err != nil {
		return err
	}
	fmt.Fprintf(command.ErrOrStderr(), "Authenticated to the GitHub OAuth App as %s.\n", token.Login)
	return nil
}

func getOAuthAppAccessToken(minValidity time.Duration) (accessToken, error) {
	cfg, err := loadOAuthAppConfig()
	if err != nil {
		return accessToken{}, err
	}
	token, err := store.GetOAuthAppToken(cfg)
	if errors.Is(err, store.ErrSecretNotFound) {
		return accessToken{}, errors.New("no OAuth App token; run `gh-auth-cli login --type oauth`")
	}
	if err != nil {
		return accessToken{}, err
	}
	if !auth.OAuthAppTokenUsable(token, minValidity) {
		return accessToken{}, fmt.Errorf("GitHub OAuth App token does not meet --min-validity %s; run `gh-auth-cli login --type oauth`", minValidity)
	}
	return accessToken{value: token.AccessToken, login: token.Login}, nil
}

func showOAuthAppStatus(out io.Writer, cfg *store.Config) error {
	if cfg.OAuthApp == nil {
		fmt.Fprintln(out, "OAuth App authentication: not configured")
		return nil
	}
	fmt.Fprintf(out, "OAuth App client ID: %s\nRequested scopes: %s\n", cfg.OAuthApp.ClientID, strings.Join(cfg.OAuthApp.Scopes, ", "))
	token, err := store.GetOAuthAppToken(cfg)
	if errors.Is(err, store.ErrSecretNotFound) {
		fmt.Fprintln(out, "OAuth App status: not authenticated")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "OAuth App account: %s (%d)\n", token.Login, token.UserID)
	expiry := "not reported"
	if !token.ExpiresAt.IsZero() {
		expiry = token.ExpiresAt.Local().Format(time.RFC3339)
	}
	fmt.Fprintf(out, "OAuth App access expiry: %s\n", expiry)
	return nil
}
