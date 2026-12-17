package cmd

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/acidghost/gh-auth-cli/internal/store"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
)

func newStatusCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show configuration and token expiry without revealing secrets",
		Args:  cobra.NoArgs,
		RunE:  runStatus,
	}
}

func runStatus(command *cobra.Command, _ []string) error {
	ctx := command.Context()
	cfg, err := store.LoadConfig()
	if errors.Is(err, store.ErrNotConfigured) {
		return errors.New("not configured; run `gh-auth-cli configure --help` for authentication setup")
	}
	if err != nil {
		return err
	}
	logger := zerolog.Ctx(ctx)
	logger.Debug().Str("profile_id", cfg.ProfileID).Msg("loading authentication status")
	out := command.OutOrStdout()
	fmt.Fprintf(out, "GitHub host:  %s\n", cfg.GitHubHost)
	userErr := showUserStatus(out, logger, cfg)
	return errors.Join(userErr, showInstallationStatus(out, cfg), showOAuthAppStatus(out, cfg))
}

func showUserStatus(out io.Writer, logger *zerolog.Logger, cfg *store.Config) error {
	if cfg.ClientID == "" {
		fmt.Fprintln(out, "User authentication: not configured")
		return nil
	}
	_, secretErr := store.GetClientSecret(cfg.ProfileID)
	fmt.Fprintf(out, "Client ID:    %s\n", cfg.ClientID)
	if secretErr == nil {
		fmt.Fprintln(out, "Client secret: stored in keyring")
	} else {
		fmt.Fprintln(out, "Client secret: unavailable")
	}
	if cfg.ActiveUserID == 0 {
		logger.Info().Msg("authentication status checked: not authenticated")
		fmt.Fprintln(out, "Status:       not authenticated")
		return nil
	}
	token, err := store.GetToken(cfg.ProfileID, cfg.ActiveUserID)
	if err != nil {
		return fmt.Errorf("load token metadata: %w", err)
	}
	fmt.Fprintf(out, "Account:      %s (%d)\n", token.Login, token.UserID)
	if token.AccessExpiresAt.IsZero() {
		fmt.Fprintln(out, "Access expiry: does not expire")
	} else {
		fmt.Fprintf(out, "Access expiry: %s\n", token.AccessExpiresAt.Local().Format(time.RFC3339))
	}
	logger.Info().
		Str("login", token.Login).
		Int64("user_id", token.UserID).
		Time("access_expires_at", token.AccessExpiresAt).
		Msg("authentication status checked")
	if token.RefreshToken == "" {
		fmt.Fprintln(out, "Refresh:      unavailable")
	} else if token.RefreshExpiresAt.IsZero() {
		fmt.Fprintln(out, "Refresh:      available")
	} else {
		fmt.Fprintf(out, "Refresh expiry: %s\n", token.RefreshExpiresAt.Local().Format(time.RFC3339))
	}
	return nil
}

func showInstallationStatus(out io.Writer, cfg *store.Config) error {
	if cfg.AppID == 0 {
		fmt.Fprintln(out, "Installation authentication: not configured")
		return nil
	}
	fmt.Fprintf(out, "App ID: %d\nInstallation ID: %d\n", cfg.AppID, cfg.InstallationID)
	if _, err := store.GetAppPrivateKey(cfg.ProfileID); err == nil {
		fmt.Fprintln(out, "App private key: stored in keyring")
	} else {
		fmt.Fprintln(out, "App private key: unavailable")
	}
	token, err := store.GetInstallationToken(cfg)
	if errors.Is(err, store.ErrSecretNotFound) {
		fmt.Fprintln(out, "Installation token: not cached")
		return nil
	}
	if err != nil {
		return fmt.Errorf("load installation token metadata: %w", err)
	}
	fmt.Fprintf(out, "Installation token expiry: %s\n", token.ExpiresAt.Local().Format(time.RFC3339))
	return nil
}
