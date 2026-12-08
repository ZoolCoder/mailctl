# Changelog

Notable changes per release. This project follows
[semantic versioning](https://semver.org). While the major version is `0`, the
config schema and CLI flags may change between minor versions; anything that
would break an existing `mailctl.yaml` or a scripted invocation is called out
under **Breaking**.

## v0.2.0 — 2026-12-09

### Added

- `zoho` provider for Zoho Mail: adds and verifies the domain, enables mail
  hosting, creates and verifies a DKIM key, and manages mailboxes, aliases and
  the catch-all. Pick the data centre with `mail.zoho.region`.
- `gworkspace` provider for Google Workspace: adds and verifies the domain
  through the Site Verification API and manages users and aliases. DKIM comes
  from `mail.gworkspace.dkim`, because Google has no API for it.
- `resend` provider for outbound mail through Resend, like `cfsending`: adds
  the domain in `mail.resend.region`, publishes its DKIM and bounce records
  and asks Resend to verify them.
- New domains on `zoho` and `gworkspace` publish MX only once the provider has
  verified the domain, so mail is never routed to an inbox that refuses it.

### Changed

- The MCP server, doctor, admin page guard and Keychain lookup now come from
  toolshell v0.5.0, shared with the other ZoolCoder tools.
- MCP: a `plan_id` is random, works once, and expires 10 minutes after
  `mail_plan`. Before, an id could be applied again and again, for as long as
  its file stayed. Any apply spends it, a failed one too, except a plan that
  deletes something, which stays for the person to apply. Plans older than a
  day are removed. Plans saved by an earlier mailctl do not apply: plan again.
- MCP: every tool call is logged to `$XDG_STATE_HOME/mailctl/mcp-calls.jsonl`.
  Each line has the tool, its input and whether it worked, never its output.
- MCP: input holding a line break or a control character is refused, and so
  is a required string left empty, such as `mail_import` with no `domain`.
  Control characters that steer a terminal are removed from every reply and
  error.
- MCP: for a plan that deletes something, the terminal command in the error is
  `mailctl apply -plan=<file> ...`, quoted for the shell. The server now finds
  that case from the refusal itself, not from the word "aborted:" in the
  error text.
- MCP: `resources/list` returns an empty list, not "method not found".
- Ctrl-C or SIGTERM now cancels every command that talks to a provider, not
  just `ui`. `apply` stops between actions, and the credentials it generated
  are still stored. The command then exits 1 with an error that says how many
  actions ran, where before the signal ended it at once. A second Ctrl-C
  still ends it at once.
- Without a home directory, `mcp` refuses to start unless `$XDG_STATE_HOME`
  is an absolute path, so its saved plans never go in a shared folder.
  Fallback credential files go under the temp directory, not
  `.local/state/mailctl` in the working directory. A credential is written
  only into a state directory that no one else can open.
- `doctor` sizes its name column to the longest check name.
- `ui -addr` with an address that is not loopback is refused with the message
  `address "…" is not loopback; the page has no login and listens on this
  machine only`. An oversized form now gets the reply "request too large".
- `$XDG_CONFIG_HOME` and `$XDG_STATE_HOME` count only when they hold an
  absolute path, as the XDG spec says. A relative value is ignored.
- A credential read from the Keychain keeps any trailing newline of its own;
  only the one `security` adds is removed. A Keychain lookup that hangs gives
  up after a minute.

### Fixed

- `mailbox add|rm` and `alias add|rm` replaced a symlinked `mailctl.yaml`
  with a regular file, which cut it off from a dotfiles repository. The edit
  now writes the file the link points to, and the link stays. The new file
  is synced to disk before it replaces the old one.
- `mailbox add` and `alias add` wrote a `${VAR}` reference into the config
  as given, and loading the config expands it. Through the MCP server, an
  agent could add a mailbox with `password_env` set to
  `${CLOUDFLARE_API_TOKEN}` and read the token back from `mail_domains`. These
  commands now refuse a value holding `${`, and `-password-env` must be a
  variable name.
- The Keychain is reached through `/usr/bin/security`, not the first
  `security` on `PATH`, so a program of that name elsewhere never receives a
  generated credential.
- Built with Go 1.26.11, which fixes a crash in the net/http HTTP/1 server
  (GO-2026-6859).

## v0.1.3 — 2026-10-13

### Changed

- The admin page runs on toolshell v0.3.2, the shared ZoolCoder admin UI, in
  place of zcadmin. The page looks and behaves the same; rule IDs and long
  code values wrap instead of widening the page, and an icon no style sizes
  stays 16px.
- The Host and cross-site checks come from `toolshell/guard`, the same code
  zoolfleet uses. The rules are unchanged.

## v0.1.2 — 2026-10-13

### Changed

- The documentation lives in one folder: English in `docs/en`, Arabic in
  `docs/ar`.
- On a phone, the pipeline diagram is drawn top to bottom instead of
  scrolling sideways.
- The documentation uses zc-supplemental-ui v0.2.1: text meets WCAG AA
  contrast, the pages carry a Content-Security-Policy, and boxes that scroll
  take keyboard focus.
- The site root is a page of its own, with a language, a description and a
  policy, in place of Antora's redirect notice.

## v0.1.1 — 2026-10-13

### Fixed

- Release packages: the deb, rpm and apk descriptions were unquoted YAML and
  broke the release configuration.

### Changed

- The documentation locks zc-supplemental-ui v0.2.0, so the site builds in CI
  with the Arabic translation and the PDF exports.
- The Homebrew cask arrives as a pull request into `develop`, the branch
  `brew tap` clones.
- Dependabot also tracks the gems that build the PDF.

## v0.1.0 — 2026-10-12

First public release.

### Added

- Declarative reconciliation of email configuration from one YAML file: DNS
  records, mailboxes, aliases, routing and deliverability policy.
- `plan`, `apply`, `audit` and `import` commands, plus imperative `mailbox`,
  `alias` and `apppass` subcommands that edit the config and then apply.
- **Purelymail** provider: mailboxes, aliases, catch-all, application
  credentials and password-recovery methods.
- **Microsoft 365** provider: domain registration and verification, the service
  DNS records, and mailboxes as licensed users with a plan-time licence seat
  check. Aliases, catch-all and DKIM enablement are rejected in validation
  because Microsoft Graph cannot express them.
- **Cloudflare Email Routing** provider for forwarding, and **Cloudflare Email
  Sending** for outbound.
- Cloudflare DNS management that refuses to overwrite records it did not create
  unless `-replace-dns` is given.
- Deliverability: SPF, DKIM, DMARC, MTA-STS, TLS-RPT and BIMI, merging every
  provider's SPF requirement into the single TXT record RFC 7208 permits, and
  optionally deploying a Cloudflare Worker to serve the MTA-STS policy.
- `mailctl version` resolves its own version from the module build info, so a
  binary installed from the module proxy reports its release and a local build
  reports its revision.
- Prebuilt binaries for Linux, macOS and Windows on `amd64` and `arm64`, with
  SHA-256 checksums.
- An agent layer, shaped like scoutjobs. `mailctl mcp` serves eleven tools over
  MCP on stdio (`doctor`, `mail_domains`, `mail_plan`, `mail_audit`,
  `mail_import`, `mail_apply`, `mailbox_add`, `mailbox_rm`, `alias_add`,
  `alias_rm`, `apppass_create`) with read-only and destructive annotations,
  and serves the skills as prompts. `mail_apply` applies only a plan saved by
  `mail_plan`, refuses on drift and refuses any deletion; a generated
  credential never appears in a reply.
- A Claude Code plugin: six skills (`mailctl-setup`, `mail-setup`,
  `mail-audit`, `mailbox-admin`, `deliverability-fix`, `provider-migrate`),
  five slash commands, a read-only `deliverability-reviewer` agent, and a
  PreToolUse hook that asks before `mailctl apply` with a prune or replace
  flag, with `-yes`, or without `-plan`. Install with
  `/plugin marketplace add zoolcoder/mailctl`. Adapters for Codex, Cursor,
  Gemini, Copilot and cloud agents live in `adapters/`.
- An eval suite in `evals/`, run with `make evals`.
- `mailctl doctor [-json]`: the binary, the Keychain, the config found and why,
  each credential and where it came from, one read-only call per provider API,
  and an NS lookup per zone.
- `mailctl domains [-json]`: the resolved config per domain, with no secret.
- `apply -plan <file>`: applies exactly a saved `plan -json` and refuses when
  live state has drifted since.
- `-edit-only` on `mailbox add` and `alias add`: edit the config and stop.
- `audit -json`: one report per domain with every check's want and got.
- `plan -json`: the action list as JSON (`schemaVersion` 1).
- Config lookup: `-config`, `$MAILCTL_CONFIG`, `./mailctl.yaml`, then
  `$XDG_CONFIG_HOME/mailctl/mailctl.yaml`.
- Credentials are read from the environment, then the macOS Keychain
  (service `mailctl`, account = the variable's name).
- `mailctl ui`: a local, read-only admin page on
  [toolshell](https://github.com/zoolcoder/toolshell): a dashboard, a page per
  domain, the plan grouped by domain, the audit per check, an activity log and
  Settings, with charts of recent runs and the plan's mix, in English or Arabic
  (right to left). It listens on loopback only, with
  no login, and refuses a foreign Host and any cross-site write.
- A Homebrew cask: `brew tap zoolcoder/mailctl https://github.com/zoolcoder/mailctl`
  then `brew install --cask mailctl`.

### Security

- Generated mailbox and app credentials go to the macOS Keychain by default
  (account = the address, or `address (app name)`). `-secrets-out` still
  writes a `0600` file; without a Keychain they go to stderr, or to a `0600`
  file under `$XDG_STATE_HOME/mailctl` when running under `mailctl mcp`.
- No credential reaches stdout on any path. Generated mailbox credentials go to
  stderr or to a `0600` file created with an exclusive open, and are reported
  only once the mailbox actually exists at the provider.
- A failing OAuth token request never echoes its response body, which can
  contain the client secret.
- Deleting a mailbox requires both `-prune` and `-prune-mailboxes`, then a
  confirmation that asks for the domain name to be typed.
- Omitting `catchAll` from the config means "leave it alone", never "delete it".

### Known limitations

- The Microsoft 365 provider has not been run against a real tenant. It is
  complete and covered by tests against a faked Graph API, but seven behaviours
  are documented rather than verified — see
  [ROADMAP.md](ROADMAP.md).
- The licence seat check is per domain, so several Microsoft 365 domains in one
  config sharing a tenant can each pass a check the other's demand would fail.
  The messages say so.
- Changing a mailbox's licence adds the new SKU without removing the old one.
  The plan output states this.
