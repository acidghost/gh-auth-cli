package cmd

import (
	"errors"
	"fmt"

	"github.com/acidghost/gh-auth-cli/internal/lock"
	"github.com/acidghost/gh-auth-cli/internal/store"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
)

type logoutOptions struct {
	all       bool
	tokenType string
}

func newLogoutCommand() *cobra.Command {
	options := logoutOptions{}
	command := &cobra.Command{
		Use:   "logout",
		Short: "Delete stored GitHub authentication",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			return runLogout(command, options)
		},
	}
	command.Flags().StringVar(&options.tokenType, "type", userTokenType, "authentication to remove: user, installation, or oauth")
	command.Flags().BoolVar(&options.all, "all", false, "delete all credentials and configuration")
	command.MarkFlagsMutuallyExclusive("type", "all")
	return command
}

func runLogout(command *cobra.Command, options logoutOptions) error {
	if err := validateTokenType(options.tokenType); err != nil {
		return err
	}
	removeOAuth := options.tokenType == oauthTokenType || options.all
	if removeOAuth {
		oauthLock, err := lock.Acquire(oauthAppLockName)
		if err != nil {
			return err
		}
		defer oauthLock.Close()
	}
	removeInstallation := options.tokenType == installationTokenType || options.all
	if removeInstallation {
		installationLock, err := lock.Acquire(installationLockName)
		if err != nil {
			return err
		}
		defer installationLock.Close()
	}
	configLock, err := lock.Acquire(configLockName)
	if err != nil {
		return err
	}
	defer configLock.Close()
	ctx := command.Context()
	cfg, err := store.LoadConfig()
	if errors.Is(err, store.ErrNotConfigured) {
		zerolog.Ctx(ctx).Debug().Msg("logout requested without existing configuration")
		return nil
	}
	if err != nil {
		return err
	}
	if removeOAuth {
		if err := store.DeleteOAuthAppToken(cfg.ProfileID); err != nil {
			return err
		}
		if options.tokenType == oauthTokenType {
			fmt.Fprintln(command.ErrOrStderr(), "GitHub OAuth App token removed.")
			return nil
		}
		if err := store.DeleteOAuthAppClientSecret(cfg.ProfileID); err != nil {
			return err
		}
	}
	// A failed configure can leave keyring entries even without a saved app ID.
	if removeInstallation {
		if err := store.DeleteInstallationToken(cfg.ProfileID); err != nil {
			return err
		}
		if err := store.DeleteAppPrivateKey(cfg.ProfileID); err != nil {
			return err
		}
	}
	if options.tokenType == installationTokenType {
		zerolog.Ctx(ctx).Info().Msg("GitHub installation credentials removed")
		fmt.Fprintln(command.ErrOrStderr(), "GitHub installation credentials removed.")
		return nil
	}
	loggedOutUserID := cfg.ActiveUserID
	if loggedOutUserID != 0 {
		if err := store.DeleteToken(cfg.ProfileID, loggedOutUserID); err != nil {
			return err
		}
	}
	logger := zerolog.Ctx(ctx)
	if options.all {
		logger.Debug().Str("profile_id", cfg.ProfileID).Msg("deleting client secret and configuration")
		if err := store.DeleteClientSecret(cfg.ProfileID); err != nil {
			return err
		}
		if err := store.DeleteConfig(); err != nil {
			return err
		}
		logger.Info().Msg("authentication and configuration removed")
		fmt.Fprintln(command.ErrOrStderr(), "Authentication and configuration removed.")
		return nil
	}
	cfg.ActiveUserID = 0
	cfg.ActiveLogin = ""
	if err := store.SaveConfig(cfg); err != nil {
		return err
	}
	logger.Info().Int64("user_id", loggedOutUserID).Msg("GitHub authentication removed")
	fmt.Fprintln(command.ErrOrStderr(), "GitHub authentication removed.")
	return nil
}
