package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/acidghost/gh-auth-cli/internal/auth"
	"github.com/acidghost/gh-auth-cli/internal/lock"
	"github.com/acidghost/gh-auth-cli/internal/store"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const (
	defaultCallbackURL = "http://127.0.0.1:17836/callback"
	// Acquire locks in order: OAuth App, installation, then config.
	configLockName = "config"
)

type configureOptions struct {
	tokenType       string
	scopes          []string
	clientID        string
	callbackURL     string
	secretStdin     bool
	appID           int64
	installationID  int64
	privateKeyStdin bool
	privateKeyFile  string
}

func newConfigureCommand() *cobra.Command {
	options := configureOptions{}
	command := &cobra.Command{
		Use:   "configure",
		Short: "Store GitHub App or OAuth App configuration and credentials",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			return runConfigure(command, options)
		},
	}
	command.Flags().StringVar(&options.tokenType, "type", "", "set to oauth to configure a GitHub OAuth App instead of a GitHub App")
	command.Flags().StringArrayVar(&options.scopes, "scope", nil, "GitHub OAuth App scope (repeatable; default for new apps: read:user)")
	command.Flags().StringVar(&options.clientID, "client-id", "", "GitHub App or OAuth App client ID")
	command.Flags().StringVar(&options.callbackURL, "callback-url", defaultCallbackURL, "OAuth callback URL configured on the app")
	command.Flags().BoolVar(&options.secretStdin, "client-secret-stdin", false, "read the client secret from stdin")
	command.Flags().Int64Var(&options.appID, "app-id", 0, "numeric GitHub App ID for installation tokens")
	command.Flags().Int64Var(&options.installationID, "installation-id", 0, "GitHub App installation ID")
	command.Flags().BoolVar(&options.privateKeyStdin, "private-key-stdin", false, "read the GitHub App PEM private key from stdin")
	command.Flags().StringVar(&options.privateKeyFile, "private-key-file", "", "read the GitHub App PEM private key from a file")
	command.MarkFlagsMutuallyExclusive("private-key-stdin", "private-key-file")
	command.MarkFlagsMutuallyExclusive("private-key-stdin", "client-secret-stdin")
	return command
}

func runConfigure(command *cobra.Command, options configureOptions) error {
	flags := command.Flags()
	installation := flags.Changed("app-id") || flags.Changed("installation-id") || flags.Changed("private-key-stdin") || flags.Changed("private-key-file")
	if options.tokenType == oauthTokenType {
		if installation {
			return errors.New("installation flags cannot be used with --type oauth")
		}
		return configureOAuthApp(command, options)
	}
	if options.tokenType != "" {
		return fmt.Errorf("invalid --type %q: expected oauth (omit for GitHub App setup)", options.tokenType)
	}
	if flags.Changed("scope") {
		return errors.New("--scope requires --type oauth")
	}
	user := !installation || flags.Changed("client-id") || flags.Changed("callback-url") || flags.Changed("client-secret-stdin")
	if user && options.privateKeyStdin {
		return errors.New("use --private-key-file when configuring both user and installation credentials")
	}
	if installation {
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
	cfg, err := loadOrCreateConfig()
	if err != nil {
		return err
	}

	var secret, privateKey string
	if user {
		secret, err = configureUser(command, cfg, options)
		if err != nil {
			return err
		}
	}
	if installation {
		privateKey, err = configureInstallation(command, cfg, options)
		if err != nil {
			return err
		}
	}
	if user {
		if err := store.SetClientSecret(cfg.ProfileID, secret); err != nil {
			return err
		}
	}
	if installation {
		if err := store.DeleteInstallationToken(cfg.ProfileID); err != nil {
			return err
		}
		if privateKey != "" {
			if err := store.SetAppPrivateKey(cfg.ProfileID, privateKey); err != nil {
				return err
			}
		}
	}
	if err := store.SaveConfig(cfg); err != nil {
		return err
	}
	zerolog.Ctx(command.Context()).Info().Str("profile_id", cfg.ProfileID).
		Bool("user", user).Bool("installation", installation).Msg("GitHub App configuration saved")
	if user {
		fmt.Fprintln(command.ErrOrStderr(), "GitHub App configuration saved; run `gh-auth-cli login` to authorize it.")
	}
	if installation {
		fmt.Fprintln(command.ErrOrStderr(), "GitHub App installation configuration saved; run `gh-auth-cli token --type installation` to mint a token.")
	}
	return nil
}

func configureUser(command *cobra.Command, cfg *store.Config, options configureOptions) (string, error) {
	if cfg.CallbackURL != "" && !command.Flags().Changed("callback-url") {
		options.callbackURL = cfg.CallbackURL
	}
	clientID, err := readClientID(command, options, cfg.ClientID, "GitHub App")
	if err != nil {
		return "", err
	}
	if cfg.ActiveUserID != 0 && cfg.ClientID != clientID {
		return "", errors.New("cannot change the client ID while logged in; run logout first")
	}
	if err := auth.ValidateCallbackURL(options.callbackURL); err != nil {
		return "", err
	}
	secret, err := readClientSecret(command.InOrStdin(), command.ErrOrStderr(), options.secretStdin, "GitHub App")
	if err != nil {
		return "", err
	}
	cfg.ClientID = clientID
	cfg.CallbackURL = options.callbackURL
	return secret, nil
}

func configureInstallation(command *cobra.Command, cfg *store.Config, options configureOptions) (string, error) {
	if !command.Flags().Changed("app-id") {
		options.appID = cfg.AppID
	}
	if !command.Flags().Changed("installation-id") {
		options.installationID = cfg.InstallationID
	}
	if options.appID <= 0 || options.installationID <= 0 {
		return "", errors.New("--app-id and --installation-id must be positive")
	}
	var privateKey string
	if options.privateKeyStdin || options.privateKeyFile != "" {
		input := command.InOrStdin()
		if options.privateKeyFile != "" {
			// #nosec G304 -- the user supplies the path to their private key.
			file, err := os.Open(options.privateKeyFile)
			if err != nil {
				return "", fmt.Errorf("open app private key: %w", err)
			}
			defer file.Close()
			input = file
		}
		const maxKeySize = 16 * 1024
		data, err := io.ReadAll(io.LimitReader(input, maxKeySize+1))
		if err != nil {
			return "", fmt.Errorf("read app private key: %w", err)
		}
		if len(data) > maxKeySize {
			return "", errors.New("app private key exceeds 16 KiB")
		}
		privateKey = strings.TrimSpace(string(data))
		if _, err := auth.ParseAppPrivateKey(privateKey); err != nil {
			return "", err
		}
	} else {
		if cfg.AppID != options.appID {
			return "", errors.New("provide the app private key with --private-key-stdin or --private-key-file")
		}
		if _, err := store.GetAppPrivateKey(cfg.ProfileID); err != nil {
			return "", appPrivateKeyHint(err)
		}
	}
	cfg.AppID = options.appID
	cfg.InstallationID = options.installationID
	return privateKey, nil
}

func loadOrCreateConfig() (*store.Config, error) {
	cfg, err := store.LoadConfig()
	if errors.Is(err, store.ErrNotConfigured) {
		return store.DefaultConfig("", "")
	}
	return cfg, err
}

func readClientID(command *cobra.Command, options configureOptions, savedID, appName string) (string, error) {
	clientID := options.clientID
	if clientID == "" {
		clientID = savedID
	}
	if clientID == "" {
		if options.secretStdin {
			return "", errors.New("--client-id is required when stdin is used for credentials")
		}
		fmt.Fprintf(command.ErrOrStderr(), "%s client ID: ", appName)
		line, err := bufio.NewReader(command.InOrStdin()).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read client ID: %w", err)
		}
		clientID = strings.TrimSpace(line)
	}
	if clientID == "" {
		return "", errors.New("client ID must not be empty")
	}
	return clientID, nil
}

func readClientSecret(in io.Reader, errOut io.Writer, fromStdin bool, appName string) (string, error) {
	if fromStdin {
		const maxSecretSize = 16 * 1024
		data, err := io.ReadAll(io.LimitReader(in, maxSecretSize+1))
		if err != nil {
			return "", fmt.Errorf("read client secret: %w", err)
		}
		if len(data) > maxSecretSize {
			return "", errors.New("client secret exceeds 16 KiB")
		}
		return nonemptyClientSecret(strings.TrimRight(string(data), "\r\n"))
	}
	input, ok := in.(*os.File)
	if !ok || !term.IsTerminal(int(input.Fd())) {
		return "", errors.New("stdin is not a terminal; pass the client secret using --client-secret-stdin")
	}
	fmt.Fprintf(errOut, "%s client secret: ", appName)
	value, err := term.ReadPassword(int(input.Fd()))
	fmt.Fprintln(errOut)
	if err != nil {
		return "", fmt.Errorf("read client secret: %w", err)
	}
	return nonemptyClientSecret(string(value))
}

func nonemptyClientSecret(secret string) (string, error) {
	if secret == "" {
		return "", errors.New("client secret must not be empty")
	}
	return secret, nil
}
