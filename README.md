# gh-auth-cli

A small host-side credential provider for Git over HTTPS and [`nono`](https://github.com/nolabs-ai/nono) CLI Command Capture (`cmd://`). It serves GitHub App user tokens, GitHub App installation tokens, and GitHub OAuth App access tokens.

This is an MVP for GitHub.com on macOS and Linux. It stores app secrets and access tokens in the operating-system keyring; the plaintext config contains only non-secret app settings and account metadata.

## GitHub App setup

Create a GitHub App under **Settings → Developer settings → GitHub Apps**. Grant only the repository and organization permissions your tools need and install the app on only the repositories it should be able to access.

- **User tokens** act as you, limited by both your access and the app's permissions and installations. Set the callback URL to `http://127.0.0.1:17836/callback`, enable expiring user authorization tokens (recommended), and generate a client secret. Use the app's **Client ID**, not the numeric App ID.
- **Installation tokens** act as the app on a specific installation, without a user login. Generate an app private key and note the numeric **App ID** and **Installation ID**. The installation ID is at the end of the URL when you open the installed app's settings on GitHub.

## GitHub OAuth App setup

Register a separate **OAuth App** under **Settings → Developer settings → OAuth Apps**. Set its authorization callback URL to `http://127.0.0.1:17836/callback`, then generate a client secret. This does not reuse an existing `gh` login.

An OAuth App acts as the signed-in user and uses [OAuth scopes](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps), not GitHub App installation permissions. Request the narrowest scopes you need. For example, `repo` can grant access to repositories beyond a particular GitHub App installation.

## Install a release

Download the archive for your OS (`darwin` for macOS or `linux`) and architecture (`amd64` or `arm64`) from [GitHub Releases](https://github.com/acidghost/gh-auth-cli/releases). Each archive contains the `gh-auth-cli` binary, README, and license.

Verify the archive before extracting it:

```bash
# Download SHA256SUMS from the same release, then:
sha256sum --ignore-missing --check SHA256SUMS # Linux
# On macOS, use: shasum -a 256 --ignore-missing --check SHA256SUMS

# Optional: verify the GitHub build provenance (requires gh):
gh attestation verify './gh-auth-cli_<version>_<os>_<arch>.tar.gz' --repo acidghost/gh-auth-cli
```

Extract the archive and put `gh-auth-cli` in a directory on your `PATH`.

## Build

Install the pinned tools with `mise install`, then build using the same GoReleaser configuration as CI:

```bash
just build
just run --help
just run --version
```

`just build` writes the host binary into GoReleaser's platform-specific directory under `dist/`. To cross-compile one target, use e.g. `just build linux amd64`. `just build-all` builds every configured target. `just run` and `just install` build and use the host binary from `dist/`. All builds use the flags and version metadata from `.goreleaser.yaml` and clean `dist/` first.

## Releases

Maintainers publish a release by pushing a semantic version tag:

```bash
git tag v1.2.3
git push origin v1.2.3
```

The release workflow runs tests, then uses the GoReleaser version pinned in `mise.toml` to publish macOS and Linux binaries for amd64 and arm64, `SHA256SUMS`, and GitHub artifact attestations. Tags such as `v1.2.3-rc.1` produce prereleases. Binaries embed the version, commit, and commit date, available via `gh-auth-cli --version`. Builds use vendored dependencies and do not run `go mod tidy` or change dependency files.

To validate locally without publishing (after `mise install`):

```bash
just release-check
just release-snapshot
```

Snapshot archives are written to `dist/`. CI uses these same recipes on pull requests. The tag-triggered release workflow runs `just release` to publish; running it locally requires a version tag and `GITHUB_TOKEN`.

## Usage

### User tokens

Configure the app. The client secret is prompted without terminal echo and saved to the OS keyring:

```bash
gh-auth-cli configure --client-id Iv1.example
```

For automation, pass the secret over stdin rather than as a command-line argument:

```bash
printf '%s' "$GITHUB_APP_CLIENT_SECRET" |
  gh-auth-cli configure --client-id Iv1.example --client-secret-stdin
```

Authenticate in the browser using authorization-code flow with PKCE:

```bash
gh-auth-cli login
```

Print the user token. By default, `token` writes only the raw token and a newline to stdout; errors go to stderr:

```bash
gh-auth-cli token --non-interactive --min-validity 20m
```

### Installation tokens

Configure one installation. This can be done on its own or alongside user authentication:

```bash
gh-auth-cli configure --app-id 12345 --installation-id 67890 \
  --private-key-stdin < app.private-key.pem

gh-auth-cli token --type installation --min-validity 20m
```

There is no `login` step. The CLI mints installation tokens on demand and reuses a cached token only if it has enough time left. `token` without `--type` still requests a user token, even if only an installation is configured.

To configure both types in one call, use `--private-key-file` so stdin remains available for the client secret. To replace a stored key, run `configure --private-key-stdin < new.private-key.pem`; the CLI reuses the saved IDs and clears the cached token.

### OAuth App tokens

```bash
gh-auth-cli configure --type oauth --client-id <oauth-app-client-id> --scope read:user
gh-auth-cli login --type oauth
gh-auth-cli token --type oauth --non-interactive --min-validity 20m
```

The client-secret prompt does not echo; use `--client-secret-stdin` for automation. Repeat `--scope` for multiple scopes. New configurations default to `read:user`; reconfiguring without `--scope` keeps the saved scopes. To change the client ID or scopes while signed in, run `gh-auth-cli logout --type oauth` first. Bare `token` and `login` still select GitHub App user authentication.

Capture uses the stored OAuth token without contacting GitHub, opening a browser, or refreshing. `--min-validity` applies only when GitHub reports an expiry. `status` shows when expiry was not reported; this is not a guarantee against revocation. After revocation or a GitHub `401` due to an invalid token, authorize again and clear the `nono` capture cache (or restart `nono`). You may need to reauthorize the OAuth App in GitHub settings to change an existing grant.

### Status and logout

```bash
gh-auth-cli status                      # show all types without revealing secrets
gh-auth-cli logout                      # remove the current user token only
gh-auth-cli logout --type installation  # remove the installation token and key, keeping the IDs
gh-auth-cli logout --type oauth         # remove the OAuth App token, keeping its configuration
gh-auth-cli logout --all                # remove all local credentials and configuration
```

Logout is local; it does not revoke issued tokens on GitHub. Configuration is stored at the platform user config location under `gh-auth-cli/config.json`. Secrets use keyring service `gh-auth-cli`. Configuring an OAuth App upgrades the config format; older binaries cannot read the upgraded file.

## Git over HTTPS

Once the CLI can serve your token, run:

```bash
gh-auth-cli setup-git

# Verify access to a private repository without printing the token:
git ls-remote https://github.com/OWNER/PRIVATE-REPO.git HEAD
```

Git can now use the helper for HTTPS clones, fetches, and pushes on `github.com`. Setup selects the only configured credential type, or lists the choices if more than one is configured. To select or switch types, run `gh-auth-cli setup-git --type installation` (or `user` or `oauth`). The helper doesn't start a login; if GitHub rejects the token, fix the login or app configuration and retry. SSH remotes are unchanged. GitHub App tokens need repository access and the relevant Contents permissions; OAuth App tokens need the appropriate scopes.

By default, setup uses Git's global config. If you already include a machine-local Git config, write directly into it instead:

```bash
gh-auth-cli setup-git --git-config ~/.gitconfig.private
```

The specified file must already be loaded by Git's global config. Setup adds two GitHub-specific entries without storing the token. It refuses to overwrite an existing GitHub helper or install the entries before another applicable global helper. Use `gh-auth-cli setup-git --remove` to remove the entries without deleting any credentials; add `--git-config <file>` to target a specific file.

For a manual setup (for example, in one repository's `.git/config`), add:

```gitconfig
[credential "https://github.com"]
    helper =
    helper = !gh-auth-cli git-credential --type=installation
```

The empty entry clears earlier helpers for GitHub. Avoid adding another helper such as `store` after this: Git can send approved credentials to every active helper. Use a remote without an embedded username unless it is `x-access-token` or the matching account for a user or OAuth App token. Don't share output from `git credential fill`; it prints the token.

## Logging

The CLI writes structured JSON logs to a platform-specific file:

- macOS: `~/Library/Logs/gh-auth-cli.log`
- Linux and other supported Unix systems: `~/.local/share/gh-auth-cli.log`

The default level is `info`. Set `GH_AUTH_CLI_LOG_LEVEL=debug` for detailed OAuth, keyring, token-validity, and refresh diagnostics:

```bash
GH_AUTH_CLI_LOG_LEVEL=debug gh-auth-cli login
```

Other zerolog levels such as `warn` and `error` are also accepted. Tokens, app private keys, client secrets, authorization codes, OAuth state, and PKCE verifiers are never logged. File logging does not change the `token` command's stdout contract.

## `nono` integration

A minimal custom credential route is available at [`examples/nono-profile.json`](examples/nono-profile.json):

For the example's user-token flow, run `gh-auth-cli login` before starting `nono`. To use an installation token instead, add `--type installation` to the capture command and remove the `/user` rule, which requires a user token. For an OAuth App token, run `gh-auth-cli login --type oauth` and add `--type oauth` to the capture command. Keep the existing endpoint rules. The `token` command never initiates an interactive login.

For tokens with a reported expiry, the 20-minute minimum validity is longer than the example’s 15-minute capture cache. The cache is not invalidated when an OAuth App token is revoked.

For Git over HTTPS, give the `https://github.com` route its own `cmd://github-git` capture and set `inject_mode` to `basic_auth`:

```bash
gh-auth-cli token --type installation --format basic-auth --min-validity 20m
```

`--format basic-auth` emits `x-access-token:<token>` plus a newline. `nono` adds the `Basic` scheme and base64-encodes the credentials, so no `credential_format` is needed. Keep the API route on the default raw format.

## Security model and MVP limitations

- The client secret, app private key, and tokens are stored in macOS Keychain or Linux Secret Service through `go-keyring`.
- An app private key can mint tokens for any installation of that app. The configured ID selects what the CLI requests; it does not restrict the key itself. Keep the key on the host and use a dedicated, least-privilege app for automation.
- OAuth state and the PKCE verifier exist only for the duration of login.
- The callback listener binds only to the configured loopback address and waits for a state-matching callback.
- User-token refresh and installation-token minting use file locks to avoid duplicate requests from concurrent captures.
- The config file is created with mode `0600`; its directory uses `0700`.
- GitHub App permissions and installation scope limit GitHub App tokens; OAuth scopes and the user’s access limit OAuth App tokens. Keep `nono` endpoint rules narrow in either case. GitHub App user tokens do not gain narrower permissions from OAuth scopes.
- On GitHub.com, the CLI supports one GitHub App with a user account and/or installation, plus one OAuth App with a separate user login. It does not support GitHub Enterprise, multiple profiles, revocation through GitHub, device flow, or policy generation.
- If GitHub rotates a refresh token but keyring persistence fails, run `gh-auth-cli login` again before the returned access token expires.
