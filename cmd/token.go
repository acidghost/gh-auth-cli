package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/acidghost/gh-auth-cli/internal/auth"
	"github.com/acidghost/gh-auth-cli/internal/lock"
	"github.com/acidghost/gh-auth-cli/internal/store"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
)

const (
	tokenFormatRaw       = "raw"
	tokenFormatBasicAuth = "basic-auth"
	defaultMinValidity   = 20 * time.Minute
	gitHubBasicUsername  = "x-access-token"
)

type tokenOptions struct {
	minValidity    time.Duration
	nonInteractive bool
	tokenType      string
	format         string
}

type accessToken struct {
	value string
	login string
}

func (options tokenOptions) validate() error {
	if options.minValidity < 0 {
		return errors.New("min-validity must not be negative")
	}
	return validateTokenType(options.tokenType)
}

func newTokenCommand() *cobra.Command {
	options := tokenOptions{}
	command := &cobra.Command{
		Use:   "token",
		Short: "Print the current access token for cmd:// capture",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			return runToken(command, options)
		},
	}
	command.Flags().DurationVar(&options.minValidity, "min-validity", defaultMinValidity, "minimum required access-token lifetime")
	command.Flags().BoolVar(&options.nonInteractive, "non-interactive", false, "fail instead of starting an interactive login (currently always enabled)")
	command.Flags().StringVar(&options.tokenType, "type", userTokenType, "access token type: user, installation, or oauth")
	command.Flags().StringVar(&options.format, "format", tokenFormatRaw, "output format: raw token or basic-auth (x-access-token:<token>)")
	return command
}

func runToken(command *cobra.Command, options tokenOptions) error {
	if err := options.validate(); err != nil {
		return err
	}
	if options.format != tokenFormatRaw && options.format != tokenFormatBasicAuth {
		return fmt.Errorf("invalid --format %q: expected raw or basic-auth", options.format)
	}
	token, err := getAccessToken(command.Context(), options)
	if err != nil {
		return err
	}
	return writeAccessToken(command.OutOrStdout(), token.value, options.format)
}

func getAccessToken(ctx context.Context, options tokenOptions) (accessToken, error) {
	switch options.tokenType {
	case installationTokenType:
		return getInstallationAccessToken(ctx, options.minValidity)
	case oauthTokenType:
		return getOAuthAppAccessToken(options.minValidity)
	default:
		return getUserAccessToken(ctx, options)
	}
}

func getUserAccessToken(ctx context.Context, options tokenOptions) (accessToken, error) {
	cfg, err := loadUserConfig()
	if err != nil {
		return accessToken{}, err
	}
	if cfg.ActiveUserID == 0 {
		return accessToken{}, errors.New("not authenticated; run `gh-auth-cli login`")
	}
	logger := zerolog.Ctx(ctx)
	logger.Debug().
		Int64("user_id", cfg.ActiveUserID).
		Dur("min_validity", options.minValidity).
		Bool("non_interactive", options.nonInteractive).
		Msg("acquiring token refresh lock")
	tokenLock, err := lock.Acquire(cfg.ProfileID + "-" + strconv.FormatInt(cfg.ActiveUserID, 10))
	if err != nil {
		return accessToken{}, err
	}
	defer tokenLock.Close()

	token, err := store.GetToken(cfg.ProfileID, cfg.ActiveUserID)
	if err != nil {
		return accessToken{}, fmt.Errorf("load GitHub token: %w; run `gh-auth-cli login`", err)
	}
	refreshed := false
	if !auth.Usable(token, options.minValidity) {
		logger.Info().
			Str("login", token.Login).
			Time("access_expires_at", token.AccessExpiresAt).
			Msg("refreshing GitHub access token")
		secret, secretErr := store.GetClientSecret(cfg.ProfileID)
		if secretErr != nil {
			return accessToken{}, fmt.Errorf("load GitHub App client secret for refresh: %w", secretErr)
		}
		token, err = auth.Refresh(ctx, cfg, secret, token)
		if err != nil {
			return accessToken{}, err
		}
		if err := store.SetToken(cfg.ProfileID, token); err != nil {
			return accessToken{}, fmt.Errorf("refreshed token but could not persist the rotated credentials: %w; run login again before the access token expires", err)
		}
		refreshed = true
	} else {
		logger.Debug().Time("access_expires_at", token.AccessExpiresAt).Msg("stored access token has sufficient validity")
	}
	logger.Info().
		Str("login", token.Login).
		Bool("refreshed", refreshed).
		Time("access_expires_at", token.AccessExpiresAt).
		Msg("serving GitHub access token")
	return accessToken{value: token.AccessToken, login: token.Login}, nil
}

func writeAccessToken(out io.Writer, token, format string) error {
	if format == tokenFormatBasicAuth {
		token = gitHubBasicUsername + ":" + token
	}
	_, err := io.WriteString(out, token+"\n")
	return err
}
