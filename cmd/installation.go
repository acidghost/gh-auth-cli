package cmd

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/acidghost/gh-auth-cli/internal/auth"
	"github.com/acidghost/gh-auth-cli/internal/lock"
	"github.com/acidghost/gh-auth-cli/internal/store"
	"github.com/rs/zerolog"
)

const installationLockName = "installation"

func installationConfigureHint() error {
	return errors.New("installation not configured; run `gh-auth-cli configure --app-id <id> --installation-id <id> --private-key-stdin`")
}

func appPrivateKeyHint(err error) error {
	if errors.Is(err, store.ErrSecretNotFound) {
		return errors.New("app private key not found; run `gh-auth-cli configure --private-key-stdin`")
	}
	return err
}

func getInstallationAccessToken(ctx context.Context, minValidity time.Duration) (accessToken, error) {
	installationLock, err := lock.Acquire(installationLockName)
	if err != nil {
		return accessToken{}, err
	}
	defer installationLock.Close()

	cfg, err := store.LoadConfig()
	if errors.Is(err, store.ErrNotConfigured) {
		return accessToken{}, installationConfigureHint()
	}
	if err != nil {
		return accessToken{}, err
	}
	if cfg.AppID == 0 {
		return accessToken{}, installationConfigureHint()
	}

	logger := zerolog.Ctx(ctx)
	token, err := store.GetInstallationToken(cfg)
	if err != nil && !errors.Is(err, store.ErrSecretNotFound) {
		return accessToken{}, err
	}
	minted := token == nil || !auth.InstallationTokenUsable(token, minValidity)
	if minted {
		privateKey, err := store.GetAppPrivateKey(cfg.ProfileID)
		if err != nil {
			return accessToken{}, appPrivateKeyHint(err)
		}
		logger.Debug().Int64("installation_id", cfg.InstallationID).Msg("minting GitHub installation token")
		token, err = auth.MintInstallationToken(ctx, cfg, privateKey)
		if err != nil {
			return accessToken{}, err
		}
		if !auth.InstallationTokenUsable(token, minValidity) {
			return accessToken{}, fmt.Errorf("new GitHub installation token does not meet --min-validity %s", minValidity)
		}
		if err := store.SetInstallationToken(cfg, token); err != nil {
			return accessToken{}, err
		}
	}
	logger.Info().Int64("installation_id", cfg.InstallationID).Bool("minted", minted).
		Time("access_expires_at", token.ExpiresAt).Msg("serving GitHub installation token")
	return accessToken{value: token.AccessToken}, nil
}
