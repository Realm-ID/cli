# BACKLOG — cli

> Roadmap, post-v1, designed-not-built, or explicitly deferred work. See
> [`TODO.md`](TODO.md) for open, actionable work.

## Later / demand-driven

- **Homebrew and other package managers** (ADR-062 §6; owner, 2026-12-16: backlog, we come back to it).
  Proposed, not approved: a public repo `Realm-ID/homebrew-tap` holding a formula over our published
  Mac and Linux archives, updated and test-installed by a scheduled job in that repo that reads the
  public releases, so the CLI repo needs no token. `brew install realm-id/tap/realm-id`.
  - Do not just uncomment the `brews:` block in `.goreleaser.yaml`: GoReleaser deprecated it (v2.10,
    read 2026-12-16), it needs a token that can write to the tap, and it would push before our draft
    release is published.
  - Owner decision first: the licence. This public repo has no licence file; the drafted config says
    Apache-2.0.
  - Test on a real Mac: the binary is not signed or notarized by Apple.
  - Bare `brew install realm-id` (homebrew-core) asks 225 stars, 90 forks or 90 watchers for a
    self-submission, plus an open-source licence.
  - Later, on demand: Scoop, winget, Docker `ghcr.io/realm-id/cli`, deb/rpm, macOS notarization.
  - When the tap is live, add the Homebrew lines back to the README.

- **Enrol a second factor from the CLI** (surfaced 2026-12-11 by the `mfa_registration_required` fix).
  Today a person with no second factor is told to enrol in the console, then retry. The BFF relays
  the issuer's ENROLL-scoped token (issuer v0.150.0) so an in-CLI TOTP enrolment is possible, but it
  is a feature (new verb, QR/secret display, a confirm step) and is not built.

- **Acting MCP server** (owner, 2026-10-27, R42). Deferred out of the split-signing delivery.
  When built, it is a thin wrapper over the CLI binary (`realm-id … --json`), so it inherits
  every CLI rule (R40 `needs_human`, R41 MFA prompts, capped keys). Rulings: root
  `plans/2026-10-27-split-signing-rulings-r19-r48.md` § R42.

- **Rewrite the CLI in TypeScript on `@realm-id/web-admin`** (owner, 2026-11-02: decided NOT NOW).
  The CLI is a console-tier client (the terminal twin of the RealmID UI, not of the BFF), so its
  natural shared library is web-admin, where the browser key dealer `dealSplitKey` already lives;
  it must not depend on the server SDK `sdk/go`. Today the only logic the two clients share is the
  split dealer (~150 lines), kept identical by the CLI testing against
  `sdk/testdata/split-vectors/vectors.json`, which is far cheaper than a rewrite. Costs of a
  rewrite: ~4,900 lines of Go + ~4,100 of tests redone; the install loses its single static binary
  (`install.sh`, Homebrew, `go install`) for a Node runtime or a much larger bundled binary, which
  matters most on CI runners (workload sessions); the CLI generates a verb for EVERY spec
  operation while web-admin covers only what the console uses; web-admin is built around a
  browser session, the CLI around device-flow / key / workload BFF sessions.
  **Revisit when** the CLI needs substantial console logic beyond the dealer (more client-side
  crypto, multi-step flows the console already implements): then the duplication grows and a TS
  CLI on web-admin starts to pay for itself.
