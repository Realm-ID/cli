# Changelog — `realm-id` CLI

Release notes for consumers of the binary. **WHAT shipped** lives here, the
**WHY** lives in `DECISIONS.md`, and open work lives in `TODO.md`.

## Unreleased

- **Issuer contract re-vendored at v0.161.0** (was v0.159.0), so the CLI matches the BFF it talks through. Two commands are new: `realm-id tenants code` sets an organization's company code once (`PUT /tenants/{id}/code`; it cannot be changed afterwards), and `realm-id me search` lists the platforms and organizations the signed-in person can open (`GET /me/search`). An error code new in this range, `invalid_bearer`, is covered by `realm-id explain`.
- **`realm-id explain` knows `invalid_bearer`.** The embedded error reference is re-vendored from sdk `c030413`: `invalid_bearer` (a refused platform token, issuer v0.161.0) replaces `bff_bearer_invalid` and `bff_bearer_expired`, and the never-emitted `bff_bearer_invalid_role` is gone.

## v0.11.0 — `roles list --tenant` (2026-12-16)

### Added

- **`realm-id roles list --tenant <id>`** lists the roles that can be given to members of one tenant (`GET /tenants/{id}/roles`). It needs `users:manage` in that tenant, not access to the platform's roles. Without `--tenant` the command reads the platform's roles, as before; a tenant saved with `config set tenant` does not change it.

### Changed

- **`roles list` no longer ignores `--tenant`.** Before, the flag was silently dropped and the platform's roles came back. `--tenant` together with `--platform` (or `--id`), or with an empty value, now exits 2.

## v0.10.3 — issuer spec v0.159.0; no command changes (2026-12-16)

### Changed

- **The embedded issuer spec is re-vendored from issuer `v0.159.0` (spec `info.version` 0.72.0, was 0.71.0).** `realm-id schema` follows it. No command, flag or output changed.
- **One new route, without a command of its own yet:** `GET /tenants/{id}/roles` lists the roles that can be given to members of one tenant, for a caller who may manage its users but not read the platform's roles. Call it with `realm-id api GET /tenants/<id>/roles`. `realm-id roles list` still reads the platform's roles.

## v0.10.2 — README's from-source install works; no command changes (2026-12-15)

### Fixed

- **The README's "From source" steps now work.** They said `go install github.com/Realm-ID/cli/cmd/realm-id@latest`, which Go refuses because the module is named `realmid.dev/cli`. They now clone the repo and run `go build`. The install script and the release binaries were not affected.

### Changed

- **No command, flag or output changed.** This is the first release whose tag is accepted only when GitHub CI is green on the tagged commit.

## v0.10.1 — step-up stops on `mfa_registration_required` instead of asking for a code (2026-12-11)

### Fixed

- **A step-up that needs a second factor you do not have now says so, instead of asking for a code.** When a gated command, or `config set tenant`, answers `412 mfa_registration_required`, the CLI no longer prompts for a TOTP code or calls `/auth/mfa/verify` (the token on that answer is enrol-only and cannot answer it). It prints the server's body plus `enrol one in the console, then retry` on stderr and exits 1, with or without a challenge token in the answer. Nothing is retried and `config set tenant` leaves the pinned workspace unchanged.

## v0.10.0 — setup action drops its unused `provider` input; README lists every verb (2026-12-06)

### Removed

- **`setup/action.yml` no longer has a `provider` input.** It was never passed to a command (`auth workload` has no `--provider`); the OIDC token always comes from the runner.

### Changed

- **README lists `user-api-keys update`, `platform-keys revoke` and `--out` on `platform-keys create`, `tenants set-owner|delete` and `config get`.** A test now fails when a verb in the usage text is missing from the README.

## v0.9.0 — passkey administration commands; issuer spec v0.154.0 (2026-12-03)

### Added

- **Passkey administration (ADR-126):** `passkeys revoke` removes a member's passkeys; `related-origins list`, `update` and `check` read, replace and probe the realm's related origins; `authenticator-models list` and `rp-id-candidates list` are read-only. Registering or signing in with a passkey needs a browser and stays out of the CLI.

### Changed

- **The embedded issuer spec is re-vendored from issuer `v0.154.0` (spec `info.version` 0.71.0), the same release the BFF pins.**

## v0.8.0 — federation-binding create and revoke need a person with a fresh TOTP; issuer spec v0.153.0 (2026-11-25)

### Changed

- **The embedded issuer spec is re-vendored from issuer `v0.153.0` (spec `info.version` 0.70.0), the same release the BFF pins.**

- **From issuer `v0.153.0`, `federation-bindings create` and `revoke` need a person with a fresh TOTP for each command.** The two routes leave the BFF-parity step-up list and sit on a CLI-local person-only list: a key or workload session still exits 8 `needs_human` with nothing sent; a person is asked for a code (`--totp` or prompt) for each create or revoke, and the one retry carries the new session token from the verify. A login code, an SMS or email code or a spent code does not count. `realm-id explain needs_human` names both operations.

## v0.7.0 — step-up routes, workload sessions that keep a person's login, and `federation-bindings revoke` (2026-11-23)

### Changed

- **`api` sends the key session (`REALM_ID_API_KEY`) on every route, as the typed verbs do.**
- **`realm-id auth workload` never replaces a person's saved session.** It exits 2, before any request, when the config already holds an `auth login` session. The setup action keeps the job's session in `$RUNNER_TEMP/realm-id/config.json` (mode 0600) through `REALM_ID_CONFIG`.
- **`realm-id auth workload` requests its OIDC token for the BFF** as the default audience; `--audience` still overrides it.
- **Step-up routes apply to every generated verb and to `realm-id api`.** A call that matches a route on the BFF's step-up list is refused with exit 8 `needs_human`, nothing sent, in a key or workload session (a `platform_mgmt_api` workload actor is admitted on platform-key mint and revoke), and a person is stepped up with a TOTP code.

### Breaking

- **More commands now exit 8 `needs_human` locally in a key or workload session**, nothing sent: the generated verbs that match a step-up route (user-api-keys create/update/delete, federation-bindings create/revoke, messaging, signing-keys rotate/split, mfa enroll/confirm/reset, credentials, reset-handle, contact-verification approve, email/phone PATCH). A script that ran them with `REALM_ID_API_KEY` or a workload session now stops; run them as a signed-in person.
- **`realm-id auth workload` exits 2** when the config already holds an `auth login` session, where it used to replace that session.
- **The default OIDC audience of `realm-id auth workload` is the BFF URL**, not the provider default; a consumer that relied on the provider default passes `--audience`.

### Added

- **`realm-id platform-keys revoke --realm <id> --keyId <id>`** revokes a platform API key. A person is asked for a TOTP code; a key or workload session exits 8 `needs_human` with nothing sent, except a workload whose service account holds `platform_mgmt_api`, which is admitted.
- **`--out <file>` on `platform-keys create`** writes the new key to a file created with mode 0600, instead of printing it.
- **`realm-id tenants set-owner`** and **`realm-id tenants delete`**.
- **`realm-id user-api-keys update`**.
- **`config.json` is written atomically**: a 0600 temporary file renamed over the target, so a token is never written into a file with wider permissions.
- **`realm-id federation-bindings revoke --platform <id> --bid <binding id>`** (`DELETE /platforms/{id}/federation-bindings/{bid}`). A soft delete: the binding is marked `status=revoked` and stays readable, and a replacement is one `create` away.

## v0.6.3 — embedded contract re-pinned to issuer v0.151.0 (spec 0.68.0) (2026-11-16)

### Changed

- **A user API key is refused on the device-authorization routes, `PUT /me/password` and
  `POST /auth/otp/issue` (`403`).** This is the issuer (v0.151.0). `realm-id api` sends the path
  exactly as typed to the BFF base URL with no `/api` prefix, so it reaches the BFF's own routes
  and only a path you write as `/api/auth/...` reaches the passthrough. The passthrough now
  denies the device routes and the other platform-token-only `/auth/*` routes for every caller
  (`404`, a session included); the typed commands never call those `/auth/*` routes. `realm-id me
  set-password` (`PUT /me/password`) with a user API key (`REALM_ID_API_KEY`) now answers `403`;
  sign in with `realm-id auth login` to use it.
- **Known gap:** the CLI cannot complete a step-up for an administrator with no second factor enrolled. A
  gated operation answers a step-up `412` and the CLI prompts for a TOTP code; enrol in the
  console first.
- **`login_confined_to_tenant` now surfaces and is explained.** A sign-in confined to one
  organisation (a device sign-in made before the release, or one proven through a single
  organisation's identity provider) answers `403 login_confined_to_tenant` when it reaches another
  organisation. Sign in again with `realm-id auth login` to reach it; `realm-id explain
  login_confined_to_tenant` prints this (error reference re-vendored from sdk `0d68bb2`).
  CLI sessions created before the release are confined to their own organisation, so a
  multi-organisation user must sign in again to switch.
- The embedded OpenAPI contract is re-pinned to issuer `v0.151.0` (spec 0.68.0).

## v0.6.2 — embedded contract re-pinned to issuer v0.147.0 (spec 0.66.0)

### Changed

- The embedded OpenAPI contract (`realm-id schema`) is now issuer `v0.147.0` / spec `0.66.0`,
  matching the BFF (`api` v0.47.0+). It adds the four `/auth/device-authorizations` routes
  (start, `inspect`, `approve`, `deny`; ADR-122) and the `/auth/token` request body is now a
  `oneOf`. **No new typed command**: these routes are reachable through `realm-id api` only.
  Existing commands and exit codes are unchanged.

## v0.6.1 — dealer splits mod λ (SPEC §14.14); no user-visible change

### Changed

- `verify-token` comment corrected: the MFA-challenge and session-revoke tokens are signed by a
  separate issuer-internal key that is never published (ADR-068 A7.b); refusal behaviour is
  unchanged. Base-trust wording removed from `signing-keys pin` help text and README.
- `signing-keys init` / `rotate` now split the private exponent modulo λ(n) per SPEC §14.14 (`d`
  reduced mod λ, `d_ri` uniform in `[1, λ)`), and the dealer is tested against the shared sdk split
  vectors (vendored, commit-pinned; `scripts/revendor-split-vectors.sh`). No user-visible change:
  existing partner shares stay valid and the share/bundle formats are unchanged.

## v0.6.0 — split signing v3: BFF-only CLI, `signing-keys`, key and workload sessions

### Breaking

- **A `401` now exits 6 (unauthenticated), no longer 7.** 7 stays forbidden (`403`, including
  `actor_required`); `platform_bearer_required` (401) exits 6. Agents that branched on 7 for an
  expired session must branch on 6 (G19).
- **No service mode.** `REALM_ID_API_KEY=rk_live_…` no longer signs the CLI in and the typed tree
  never calls the issuer: `rk_live_` exits 2 offline with a pointer to `user-api-keys create`
  (`doctor` still reads it, R57). A `uk_live_` key becomes a BFF key session (`POST
  /auth/key-session`, key in the body).

### Added

- Vendored issuer spec re-vendored at issuer v0.144.0 (spec 0.65.0); the new split-signing routes stay
  hand-written under `signing-keys`, not generated.
- `realm-id config set tenant <id> [--totp CODE]` answers a workspace's MFA challenge (R41): prompt or
  `--totp`, verify, adopt the new `session_token`; off a terminal with no code it exits 3. A step-up
  retry (`user-api-keys create`, `signing-keys ...`) now carries the verified session's token instead
  of the deleted one.
- `realm-id signing-keys init|upload|status|pin|extend|cancel|rotate|recover|downgrade` (G14).
  `rotate` and `recover` take the rotation lease themselves and upload with `lease_id` (owner
  ruling C5#1); `downgrade --cosign-from file:PATH` takes the downgrade's own challenge (C5#4);
  `pin` prints a standard `{"keys":[…]}` JWKS (C5#6). Example: `realm-id signing-keys init --realm R
  --kid k1 --share-to file:shares.json --out ./out`. `--share-to` takes `file:` (sealed under
  `REALM_ID_SHARE_KEK`) and `stdout` only; `gsm:`/`redis:` are not in this build.
- `realm-id auth workload` (CI OIDC token to a workload session), `user-api-keys create`,
  `platform-keys create`; a `412` step-up takes `--totp` and retries (R40/R41).
- Exit 8 (`needs_human`: person-only verbs in a key or workload session send nothing; R72's
  `platform_mgmt_api` actor may mint platform keys) and exit 9 (share, cosignature, handshake).
- `explain needs_human` and `explain split_upload_not_allowed` from a CLI-local table (the vendored
  error reference is re-vendored only at a release tag).
- The embedded spec is NOT re-vendored in this change.

## v0.5.1 — phone proof and invitation resend commands (owner ruling) (2026-10-19)

### Added — `realm-id contacts proof`, `realm-id proof confirm`, `realm-id invitations resend`

The holder's phone proof and invitation resend are typed commands now (owner ruling 2026-10-19;
no re-vendor, the routes were already in the embedded spec). Example: `realm-id contacts proof
--contact_id ID --field delivery_mode=sms` sends a code to your own phone, then `realm-id proof
confirm --contact_id ID --field code=123456` proves it; `realm-id invitations resend --tenant T
--inviteId ID` re-sends an outstanding invitation.

## v0.5.0 — `messaging` commands (ADR-115) and the issuer `v0.139.0` contract (R7 + R9) (2026-10-19)

### Added — `realm-id messaging describe|update|revoke --channel sms|whatsapp` (ADR-115)

Your realm's own SMS (Twilio) or WhatsApp (Meta) credentials, from the issuer `v0.138.0` spec
already embedded (no re-vendor). The write-only secrets (`auth_token`, `api_key_secret`,
`access_token`) are REFUSED as `--field` or `--json`, because a flag value lands in shell history
and in `ps`. Give the secret on stdin: `--secret-stdin` (one line becomes `auth_token` for sms,
`access_token` for whatsapp), a JSON body piped on stdin, or a hidden prompt when stdin is a
terminal. Example: `realm-id messaging update --channel sms --field account_sid=AC... --field
from_number=+1555... --secret-stdin < token.txt`. `realm-id explain messaging` prints the guide.
`messaging revoke` joins the two key revokes as the third DELETE the binary carries.

### Changed — embedded issuer contract `v0.139.0` (spec 0.63.0, R7 + R9)

Re-vendored from the issuer `v0.139.0` release tag; the cli and the BFF pin the same issuer release
again. The new `config.contacts.unique_kinds` field, `GET /me/contacts` and the invitation token
fields arrive through the existing commands. Two new routes stay OUT of the typed tree, as before
the re-vendor, until exposure is ruled on (ADR-062 §5): the holder's phone proof
(`/me/contacts/{id}/proof[/confirm]`) and invitation resend. Both are reachable via `realm-id api`.

## v0.4.0 — helper commands (`doctor`, `explain`, `verify-token`, `plan-import`) and the issuer `v0.137.0` contract (2026-10-17)

### Changed — issuer contract re-pinned to `v0.137.0` (spec `0.59.0`); new verb `users bulk-status`

Supersedes the `v0.136.0` pin below, keeping step with the BFF (api `main`). The issuer added
`POST /tenants/{id}/users/bulk-status`, exposed as `realm-id users bulk-status --tenant T
--field status=suspended --json ...` (body fields `user_ids`, `status`; owner ruling 2026-10-16). It suspends or deactivates up to 500
members in one call; `--status` is required with no default, as on the console.

### Changed — issuer contract re-pinned to `v0.136.0` (spec `0.54.0`)

Moves from `v0.134.0` to the issuer prod runs. Interim pins to `v0.135.1` (burned) and `v0.135.2`
were replaced before any cli release. The embedded spec no longer lists login `custom_claims` or
`viewer` as an `outgoing_owner_role`. The issuer removed both in `v0.136.0` as a flagged,
owner-approved breaking change. The command tree is unchanged: 16 resources and 59 verbs, identical
`--help` before and after. This keeps the pin in step with the BFF (api `main`), which the umbrella
`issuer-pin-parity` check requires.

### Added — `realm-id explain <error_code>`

Offline lookup of an error code in the SDK's error reference (vendored at sdk `4bf71a51`): returns every row for the
code with its section, `when`/`meaning`, `what_to_do` and `source_sha`. An unknown code exits 1 with
`unknown_error_code` and "did you mean" suggestions; a usage error exits 2. Same `--output json|text` rule and JSON
envelope as the other helper commands. Re-vendor with `scripts/revendor-error-reference.sh <sdk sha>`.

### Changed — helper commands share a JSON envelope; `doctor` exits 3 when incomplete

`verify-token`, `doctor` and `plan-import` print `{"command","ok","errors":[{"code","message"}],…}` (`valid` is now `ok`).
`doctor` exits 3 when nothing failed but a check was skipped. `verify-token` refuses non-access tokens
(`not_an_access_token`) and lists `not_checked` (aud, revocation). `doctor --realm` rejects a key minted for another realm.


### Added — `realm-id doctor`

Checks a partner backend's RealmID config: issuer health (body, not status code), realm discovery,
JWKS, and with `REALM_ID_API_KEY` that the key is accepted and its minted token verifies. One line per
check, PASS/FAIL/SKIP, the count of checks run, non-zero exit on any FAIL.

### Added — `realm-id plan-import <csv>`

Offline validation of a bulk user-import file before any write: required columns, UUID `user_id`,
duplicates, malformed emails/phones, provider pairs, `created_at`, the 1000-row cap. Every problem
carries a row number; a summary and a "not checked offline" list close the report. Never calls the API.

### Added — `realm-id verify-token <jwt>`

Verifies an access token's RS256 signature against the realm JWKS, checks `exp`/`nbf` (and `--aud`
when given), and prints each claim with a one-line plain-words meaning. JSON when piped. The JWKS
base is the configured issuer, never the token's own `iss` host.

### Changed — embedded issuer spec re-pinned `v0.131.0` → `v0.134.0` (spec `0.52.0` → `0.53.0`); new `users password-reset`

Kept in step with the BFF (`scripts/issuer-pin-parity.py`). **One new typed command:**
`realm-id users password-reset` (`POST /tenants/{tid}/users/{uid}/password-reset`, ADR-111) emails
a member a single-use reset link; non-destructive, needs `users:manage`. The anonymous
`/auth/password/reset` token routes are deliberately not typed commands.

### Changed — embedded issuer spec re-pinned `v0.121.1` → `v0.131.0` (spec `0.46.0` → `0.52.0`)

Kept in step with the BFF (`api` re-pinned the same day; `scripts/issuer-pin-parity.py`
requires both to name one issuer release). **The command tree is unchanged**: listing the verbs
of all 19 resources before and after gives identical output (137 lines). What moved is response
schemas, e.g. `LogoutResponse` with `sid`/`revoked_sids` (ADR-109 D11).

### Changed — the vendored issuer spec comes from a release TAG, not a working tree

`openapi.yaml` is not documentation: the entire command tree is generated from
it at startup, so a wrong vendor is a wrong **program**, not a wrong document.
It was re-synced with `//go:generate cp ../../../issuer/docs/swagger.yaml
openapi.yaml` — a copy from the sibling **working tree**, which could vendor an
unreleased, mid-edit or dirty spec with nothing anywhere noticing.

- **`scripts/revendor-spec.sh <vX.Y.Z>`** replaces that `cp`. Release tags only;
  a branch, `HEAD` or a path is refused. Reads the *tagged blob* (`git show
  <tag>:`, never the worktree) or `gh api` pinned to the same ref, and prints a
  summary of which paths and schemas moved.
- **`cmd/realm-id/ISSUER_CONTRACT`** — new: the issuer release tag this binary's
  commands come from, plus the spec's `info.version` and a `sha256`.
- **`cmd/realm-id/spec_contract_test.go`** — new: the embedded bytes must be the
  bytes `ISSUER_CONTRACT` names, the pin must look like a release tag, and the
  spec must still yield a real command tree (101 commands at issuer `v0.121.1`).
- The `//go:generate` directive is **not** replaced with one that calls the
  script: `go generate ./...` must not silently re-vendor, because choosing the
  issuer release is a decision, not a build step.

No change to the vendored spec itself — the committed copy already hashed
byte-identical to issuer `v0.121.1`, so **the command tree is unchanged**. What
changed is that this is now provable rather than assumed.

Cross-repo: `Realm-ID/project`'s `scripts/issuer-pin-parity.py` (in its `make
check`) fails when this pin and `Realm-ID/api`'s disagree — in session mode
every generated command is sent through that BFF's `/api/*` passthrough, so the
two must name the same issuer release.

## v0.3.7 — write-side query flags stop calling themselves filters (2026-09-05)

### Fixed

- `--help` no longer labels every query flag "(filter)". A flag on a GET
  (narrows or pages a result set) still reads `(filter)`; a flag on a
  write (POST/PATCH/PUT/DELETE) now reads `(option — changes what this
  call does, not what it returns)`. Fixes `role-templates update`'s
  `--override_seated` (an ADR-101 seat-guard override, not a filter) and
  `scopes rename`'s `--dry_run` (skips the write, not a filter). See
  `DECISIONS.md`.

## v0.3.6 — the seat guard reaches `role-templates update` (2026-09-05)

### Changed

- Re-vendored the issuer spec `0.44.0` → `0.46.0` (issuer `v0.121.0`/
  `v0.121.1`, ADR-101). `role-templates update` gains an optional
  `--override_seated` flag; no other command, flag, or required-ness changed.
  `role-templates` stays create/list/update, no `delete` verb (ADR-062 §5).
  See `DECISIONS.md`.

## v0.3.5 — the spec catches up six issuer releases (2026-09-04)

### Changed

- Re-vendored the issuer spec `0.38.0` → `0.44.0` (the measured gap was six
  releases, not the five the tracking item's title said). Command tree
  unchanged at the group/verb/path level — 3 endpoints gained optional
  pagination flags (`--cursor`/`--limit`) only, no breaking changes. See
  `DECISIONS.md`.

## v0.3.4 — credential commands reach the CLI (2026-09-01)

Re-vendors the issuer spec `0.37.0` → `0.38.0` (ADR-102/103/104/105), which
prod has been serving since issuer `v0.116.0`. As with the last two releases the
CLI is tagged AFTER the deploy, so prod served the surface before the CLI
described it.

### Added — `me set-password` and `users set-credentials` (ADR-104)

The re-vendor introduced two trailing segments the derivation could not
classify, and `TestEverySpecSegmentIsClassified` failed rather than quietly
dropping them — which is the guard working. An unclassified operation is ABSENT
from the typed tree and reachable only through `realm-id api`.

Both are classified the same way as the existing `role` / `status` / `owner`
segments: a PUT that REPLACES a named sub-resource of its parent.

- `me set-password` — `PUT /me/password`. The SELF route: the caller changes
  their own password and must present `current_password` unless none is set, so
  the CLI cannot use it to act on anyone else, and an agent holding the session
  already holds the authority it confers.
- `users set-credentials` — `PUT /tenants/{tid}/users/{uid}/credentials`, the
  admin counterpart. ⚠️ What it writes is an ASSERTION, not a proof: the
  credential carries `must_change` and the holder's next login answers
  `403 password_must_change` until they replace it. An operator reaching for
  this to "log in as" somebody does not get that, by design.

### Unchanged — no command for the rest of the release

ADR-102's `product_roles` is a request FIELD on `/auth/token`, not a route;
ADR-103's `delivery_mode` likewise. ADR-105 removes wire fields and adds
nothing. None of them grows the command tree, and none needed a decision.

## v0.3.3 — the role vocabulary reaches the CLI (2026-08-30)

- Spec re-vendored to issuer `0.37.0`, which adds the **`role-templates`**
  resource (ADR-101 D1's write side): `create`, `list`, `update`.
- Exposing it was a deliberate review decision, not a side effect of the
  re-vendor — `TestTopLevelResourceGroupsAreReviewed` fails on any NEW resource
  group until someone decides. The reasoning is recorded there: the surface is
  base-realm-GATED rather than RI-private, so a partner reaching it gets an
  honest `403` naming the ADR-097 replacement, and D1 exists precisely so
  RealmID can add a role without a release — which an agent-first CLI is the
  natural place to script.
- No `delete` verb, matching `roles`: ADR-062 §5 skips a destructive DELETE that
  is not a revocation.

### This file starts on 2026-08-28, and the fourteen releases before it are not in it

`v0.2.0` through `v0.3.1` — fourteen tags — shipped with no release notes, and
they are **deliberately not backfilled**. Reconstructing them from commit
subjects produces a document that reads as authoritative and is not: a commit
subject records what a diff did, not what changed for someone running the
binary, and nobody would be able to tell the reconstructed entries from the
observed ones afterwards. For anything tagged before this file existed, the
record is `git log <tag>` plus the dated entry in `DECISIONS.md`.

(`TODO.md` and the item that asked for this file both said "twelve tags". There
are fourteen: `v0.2.0`–`v0.2.11`, `v0.3.0`, `v0.3.1`. The count was written
before the two `v0.3.x` releases and was never revised — which is itself the
argument against backfilling from memory.)

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)-ish, newest
first. Versions are the git tags that trigger `release.yml`.

---

## v0.3.2 — the spec re-vendor for ADR-101's role set (2026-08-30)

### Changes

### Changed — ADR-101: the role set is RealmID's, and one command disappears

Spec re-vendor to issuer `0.36.0`. The command tree derives from the embedded
OpenAPI contract at runtime, so this is what actually changed in the binary:

- **`starter-roles create` is GONE.** It opted a realm into the `admin`/`viewer`
  templates. `admin` is now part of the set every realm receives and `viewer`
  no longer exists, so the endpoint could only refuse; it was deleted
  server-side rather than left returning 400, and answers `404`.

- **`roles` SURVIVES with all four verbs**, and that is worth stating because
  ADR-101's own consequences list predicted the resource would disappear. It
  does not: authoring is base-realm-GATED, not deleted. `roles create` /
  `update` / `delete` / `rename` still exist and now answer
  `403 role_authoring_retired` for every realm but RealmID's own, while
  `roles list` and `roles disable` / `enable` are unchanged and open to every
  realm owner. A CLI that hid them would be lying about the API.

- **`roles create` and `roles update` no longer accept `--field
  required_mfa_methods=…` or `--field can_invite_roles=…`.** Both fields left
  the contract with the columns behind them; the issuer now ANNOUNCES an ignored
  body key via a `Warning: 299` header (issuer v0.108.0), so a stale script gets
  told rather than silently dropped.

- **`integration-installations create` takes `permissions`, not `role_id`.** An
  installation states the authority it confers as an array of ADR-074 catalog
  permissions, bounded by the installing actor's own authority (ADR-101 D7).

### Changed — BREAKING: sixteen generated commands are renamed

The typed command tree derives `<resource> <verb>` from the embedded OpenAPI
spec. A trailing static path segment that `actionVerb` did not name was treated
as a collection noun, so each such action segment became its own **top-level
resource** whose verb was `create`. Thirteen of them shipped that way. They now
derive as `<parent collection> <action>`, which is the shape the rest of the
tree already used (`roles rename`, `users set-role`, `domains claim`).

| Old command | New command | Operation |
|---|---|---|
| `revoke create` | `service-accounts revoke` | `POST /tenants/{id}/service-accounts/{said}/revoke` |
| `deactivate create` | `service-accounts deactivate` | `POST /tenants/{id}/service-accounts/{said}/deactivate` |
| `reset-handle create` | `service-accounts reset-handle` | `POST /tenants/{id}/service-accounts/{said}/reset-handle` |
| `revoke-all create` | `sessions revoke-all` | `POST /platforms/{id}/sessions/revoke-all` |
| *(unreachable)* | `sessions revoke` | `POST /tenants/{id}/users/{uid}/sessions/revoke` |
| `import create` | `users import` | `POST /tenants/{id}/users/import` |
| `hand-back create` | `users hand-back` | `POST /tenants/{id}/users/{uid}/hand-back` |
| `disable create` | `integrations disable` | `POST /platforms/{id}/integrations/{iid}/disable` |
| `enable create` | `integrations enable` | `POST /platforms/{id}/integrations/{iid}/enable` |
| *(unreachable)* | `roles disable` | `POST /platforms/{id}/roles/{roleId}/disable` |
| *(unreachable)* | `roles enable` | `POST /platforms/{id}/roles/{roleId}/enable` |
| `delink create` | `contacts delink` | `POST /tenants/{id}/users/{uid}/contacts/{contactId}/delink` |
| `leave create` | `memberships leave` | `POST /me/memberships/{tenantId}/leave` |
| `tenant-choice create` | `me tenant-choice` | `POST /me/tenant-choice` |
| `request create` | `sso-domains request` | `POST /platforms/{pid}/tenants/{tid}/sso-domains/{domain}/request` |
| `pending list` | `domains list-pending` | `GET /domains/pending` |

**Three operations marked *(unreachable)* were not renamed — they were
absent.** `roles disable` and `roles enable` collided with the `integrations`
pair on the bogus group name `disable`/`enable`, and `sessions revoke` collided
with the service-account revoke on `revoke`; the collision tie-break dropped one
of each. Fixing the grouping puts them in different groups, so all six now
generate. The tree goes from 94 commands in 44 groups to **97 commands in 35
groups**.

**Migration.** Every rename is a mechanical `s/<segment> create/<parent>
<segment>/` in scripts; `realm-id <resource>` lists a group's verbs and
`realm-id --help` lists the groups. Nothing about the underlying HTTP call
changed — same method, same path, same flags — so `realm-id api` invocations are
unaffected.

### Fixed

- An unrecognised trailing path segment now produces **no command** instead of a
  guessed one. It is reported by `TestEverySpecSegmentIsClassified`, so a future
  spec re-vendor that introduces one fails the build until someone names it —
  the review that did not happen the first time. The operation stays reachable
  via `realm-id api`.

### Not released

**No tag is cut for this.** The renames break every shipped binary's command
surface and there is nothing else queued behind them; releasing is a separate,
deliberate act. Rationale: `DECISIONS.md` 2026-08-28.
