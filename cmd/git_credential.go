package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
)

const gitCredentialLineLimit = 65535

func newGitCredentialCommand() *cobra.Command {
	options := tokenOptions{nonInteractive: true}
	command := &cobra.Command{
		Use:   "git-credential [flags] <operation>",
		Short: "Serve Git credentials (normally configured by setup-git)",
		Args:  cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			if args[0] != "get" {
				// Git's store and erase notifications do not manage our keyring.
				return nil
			}
			return runGitCredentialGet(command, options)
		},
	}
	command.Flags().StringVar(&options.tokenType, "type", userTokenType, "access token type: user, installation, or oauth")
	command.Flags().DurationVar(&options.minValidity, "min-validity", defaultMinValidity, "minimum required access-token lifetime")
	return command
}

func runGitCredentialGet(command *cobra.Command, options tokenOptions) error {
	if err := options.validate(); err != nil {
		return err
	}
	request, err := readGitCredentialRequest(command.InOrStdin())
	if err != nil {
		return err
	}
	if request["protocol"] != "https" || !isGitHubGitHost(request["host"]) {
		return nil
	}
	username := request["username"]
	if username == "" {
		username = gitHubBasicUsername
	}
	if options.tokenType == installationTokenType && username != gitHubBasicUsername {
		return nil
	}
	token, err := getAccessToken(command.Context(), options)
	if err != nil {
		return err
	}
	if username != gitHubBasicUsername && !strings.EqualFold(username, token.login) {
		return nil
	}
	if err := validateGitPassword(token.value); err != nil {
		return err
	}
	_, err = fmt.Fprintf(command.OutOrStdout(), "username=%s\npassword=%s\n\n", username, token.value)
	return err
}

func isGitHubGitHost(host string) bool {
	return strings.EqualFold(host, "github.com") || strings.EqualFold(host, "github.com:443")
}

func readGitCredentialRequest(in io.Reader) (map[string]string, error) {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(nil, gitCredentialLineLimit)
	attributes := make(map[string]string, 3)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" || strings.ContainsAny(line, "\x00\r") {
			return nil, errors.New("malformed Git credential request")
		}
		switch key {
		case "url":
			return nil, errors.New("credential helper requires separate protocol and host fields")
		case "protocol", "host", "username":
			if _, present := attributes[key]; present {
				return nil, errors.New("duplicate Git credential attribute")
			}
			attributes[key] = value
		}
	}
	if scanner.Err() != nil {
		return nil, errors.New("could not read Git credential request")
	}
	return attributes, nil
}

func validateGitPassword(value string) error {
	if value == "" || strings.ContainsAny(value, "\x00\r\n") || len("password=\n")+len(value) > gitCredentialLineLimit {
		return errors.New("access token cannot be used as a Git credential")
	}
	return nil
}
