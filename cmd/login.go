package cmd

import (
	"errors"
	"fmt"

	"github.com/acidghost/gh-auth-cli/internal/auth"
	"github.com/acidghost/gh-auth-cli/internal/lock"
	"github.com/acidghost/gh-auth-cli/internal/store"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
)

func newLoginCommand() *cobra.Command {
	var tokenType string
	command := &cobra.Command{
		Use:   "login",
		Short: "Authorize a GitHub App or OAuth App using a browser and PKCE",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			switch tokenType {
			case userTokenType:
				return runUserLogin(command)
			case oauthTokenType:
				return runOAuthAppLogin(command)
			default:
				return fmt.Errorf("invalid --type %q: expected user or oauth", tokenType)
			}
		},
	}
	command.Flags().StringVar(&tokenType, "type", userTokenType, "authentication type: user or oauth")
	return command
}

func runUserLogin(command *cobra.Command) error {
	ctx := command.Context()
	cfg, err := loadUserConfig()
	if err != nil {
		return err
	}
	logger := zerolog.Ctx(ctx)
	logger.Info().Str("profile_id", cfg.ProfileID).Msg("starting GitHub authorization")
	logger.Debug().Msg("loading GitHub App client secret from keyring")
	secret, err := store.GetClientSecret(cfg.ProfileID)
	if err != nil {
		return fmt.Errorf("load GitHub App client secret: %w", err)
	}
	token, err := auth.Login(ctx, cfg, secret, command.ErrOrStderr())
	if err != nil {
		return err
	}
	configLock, err := lock.Acquire(configLockName)
	if err != nil {
		return err
	}
	defer configLock.Close()
	// Merge with any changes to the other modes made while the browser was open.
	latest, err := store.LoadConfig()
	if errors.Is(err, store.ErrNotConfigured) || (err == nil && (latest.ProfileID != cfg.ProfileID || latest.ClientID != cfg.ClientID || latest.CallbackURL != cfg.CallbackURL)) {
		return errors.New("GitHub App configuration changed during authorization; run login again")
	}
	if err != nil {
		return err
	}
	cfg = latest
	if cfg.ActiveUserID != 0 && cfg.ActiveUserID != token.UserID {
		if err := store.DeleteToken(cfg.ProfileID, cfg.ActiveUserID); err != nil {
			return err
		}
	}
	if err := store.SetToken(cfg.ProfileID, token); err != nil {
		return err
	}
	cfg.ActiveUserID = token.UserID
	cfg.ActiveLogin = token.Login
	if err := store.SaveConfig(cfg); err != nil {
		return err
	}
	logger.Info().
		Str("login", token.Login).
		Int64("user_id", token.UserID).
		Time("access_expires_at", token.AccessExpiresAt).
		Time("refresh_expires_at", token.RefreshExpiresAt).
		Msg("GitHub authorization completed")
	fmt.Fprintf(command.ErrOrStderr(), "Authenticated to GitHub as %s.\n", token.Login)
	return nil
}
