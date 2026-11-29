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

const defaultCallbackURL = "http://127.0.0.1:17836/callback"

type configureOptions struct {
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
		Short: "Store GitHub App configuration and credentials",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			return runConfigure(command, options)
		},
	}
	command.Flags().StringVar(&options.clientID, "client-id", "", "GitHub App client ID")
	command.Flags().StringVar(&options.callbackURL, "callback-url", defaultCallbackURL, "OAuth callback URL configured on the GitHub App")
	command.Flags().BoolVar(&options.secretStdin, "client-secret-stdin", false, "read the GitHub App client secret from stdin")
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

	cfg, err := store.LoadConfig()
	if errors.Is(err, store.ErrNotConfigured) {
		cfg, err = store.DefaultConfig("", "")
	}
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
	if options.clientID == "" {
		options.clientID = cfg.ClientID
	}
	if options.clientID == "" {
		if options.secretStdin {
			return "", errors.New("--client-id is required when stdin is used for credentials")
		}
		fmt.Fprint(command.ErrOrStderr(), "GitHub App client ID: ")
		line, err := bufio.NewReader(command.InOrStdin()).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read client ID: %w", err)
		}
		options.clientID = strings.TrimSpace(line)
	}
	if options.clientID == "" {
		return "", errors.New("client ID must not be empty")
	}
	if cfg.ActiveUserID != 0 && cfg.ClientID != options.clientID {
		return "", errors.New("cannot change the client ID while logged in; run logout first")
	}
	if err := auth.ValidateCallbackURL(options.callbackURL); err != nil {
		return "", err
	}
	secret, err := readClientSecret(command.InOrStdin(), command.ErrOrStderr(), options.secretStdin)
	if err != nil {
		return "", err
	}
	if secret == "" {
		return "", errors.New("client secret must not be empty")
	}
	cfg.ClientID = options.clientID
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

func readClientSecret(in io.Reader, errOut io.Writer, fromStdin bool) (string, error) {
	if fromStdin {
		data, err := io.ReadAll(io.LimitReader(in, 16*1024))
		if err != nil {
			return "", fmt.Errorf("read client secret: %w", err)
		}
		return strings.TrimRight(string(data), "\r\n"), nil
	}
	input, ok := in.(*os.File)
	if !ok || !term.IsTerminal(int(input.Fd())) {
		return "", errors.New("stdin is not a terminal; pass the client secret using --client-secret-stdin")
	}
	fmt.Fprint(errOut, "GitHub App client secret: ")
	value, err := term.ReadPassword(int(input.Fd()))
	fmt.Fprintln(errOut)
	if err != nil {
		return "", fmt.Errorf("read client secret: %w", err)
	}
	return string(value), nil
}
