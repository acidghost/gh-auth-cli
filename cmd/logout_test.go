package cmd

import (
	"context"
	"errors"
	"testing"

	"github.com/acidghost/gh-auth-cli/internal/store"
	"github.com/zalando/go-keyring"
)

func TestLogoutAllRemovesOrphanedAppPrivateKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	keyring.MockInit()

	cfg, err := store.DefaultConfig("Iv1.example", defaultCallbackURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	// A failed configure can leave the key in the keyring without saving the app ID.
	if err := store.SetAppPrivateKey(cfg.ProfileID, "test key"); err != nil {
		t.Fatal(err)
	}

	if _, err := invokeAuthCommand(context.Background(), "", "logout", "--all"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetAppPrivateKey(cfg.ProfileID); !errors.Is(err, store.ErrSecretNotFound) {
		t.Fatalf("expected private key to be removed, got %v", err)
	}
}
