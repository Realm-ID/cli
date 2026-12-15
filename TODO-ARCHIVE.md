# TODO-ARCHIVE — cli

> Closed and retired records, moved verbatim out of `TODO.md`. See
> [`TODO.md`](TODO.md) for open, actionable work.

## Split signing: dealer conformance to SPEC §14.14

> **CLOSED 2026-11-02, same day it was filed, by a DIFFERENT route than the item said.** The owner
> reversed "move the dealer onto sdk/go": the CLI is a console-tier client and keeps its own dealer,
> now splitting mod λ (`dealFrom`/`splitWithDRI` in `cmd/realm-id/signing_keys.go`) and held to the
> shared vectors by `cmd/realm-id/dealer_test.go` over a commit-pinned vendored copy. See
> `DECISIONS.md` 2026-11-02. The original item, verbatim:

- [ ] **Move the dealer onto sdk/go (SPEC §14.14, owner ruling 9; W11 plan item 4).**
  `cmd/realm-id/signing_keys.go` `dealKey` still splits modulo φ on the unreduced `key.D`, while
  SPEC §14.14 makes λ canonical and says the CLI dealer is REPLACED by the sdk/go dealer. Signing is
  unaffected (λ divides φ), so this is conformance, not a live fault. Blocker: sdk/go exports no
  dealer (`splitExponent` in `go/rotation.go` is unexported), so this needs an sdk/go export + go
  release first, then the CLI drops its copy and pins sdk/go (no `replace`; the module is published
  now, which removes the reason recorded in `DECISIONS.md` 2026-10-29 E6). Found 2026-11-02.

---


> **CLOSED 2026-09-06, same day it was filed.** The working-tree `cp`
> re-vendor (`//go:generate cp ../../../issuer/docs/swagger.yaml openapi.yaml`)
> is gone: `scripts/revendor-spec.sh` vendors from a release tag only,
> `cmd/realm-id/ISSUER_CONTRACT` records which one, and
> `cmd/realm-id/spec_contract_test.go` proves the embedded bytes are that one
> and still yield a real command tree. Cross-repo alignment with the BFF is
> enforced by the umbrella's `scripts/issuer-pin-parity.py`. See
> `DECISIONS.md` 2026-09-06.

---

## The vendored spec is FIVE issuer releases behind (`0.38.0` vs `0.44.0`)

> ⚠️ **Read `0.44.0` below as HISTORY, not as current.** This record closes the
> FIRST of two re-vendors. `cli v0.3.6` later took the spec `0.44.0` → `0.46.0`
> (issuer `v0.121.0`/`v0.121.1`, ADR-101), which has its own `CHANGELOG.md`
> entry. As of 2026-09-13 the vendored spec is byte-identical to
> `issuer/docs/swagger.yaml` — both hash `5e139f99aa68c3b2…` — so the CLI is
> not behind at all. What IS still open is narrower and lives in
> [`TODO.md`](TODO.md): the pin is verified real and consistent, never
> *current*.

> ~~**CLOSED 2026-09-04.**~~ **CLOSED 2026-09-04** — Re-vendored `cmd/realm-id/openapi.yaml` from
> `issuer/docs/swagger.yaml`, `info.version` `0.38.0` → `0.44.0`. The
> title's "FIVE" was itself stale — the measured gap was **SIX**. Command-
> tree diff (via the CLI's own `buildCommands()`, before/after) is the
> deliverable: **0 commands added/removed, 0 flags renamed, 0
> required-ness changes.** 3 endpoints gained optional pagination flags
> only (`--cursor`/`--limit` on `service-accounts list`, `sources list`,
> `sso-domains list`), matching the issuer's pagination-input-validation
> rollout. `role-templates` (create/list/update, no delete) unchanged,
> still no `delete` verb, per ADR-062 §5. The `409 last_owner` and the new
> `400 invalid_cursor`/`400 invalid_limit` are response-shape/status
> additions the command struct doesn't model and needed no code change —
> the CLI already forwards whatever status the issuer returns. No breaking
> changes; `go build ./...` clean, `go test ./...` green (12.172s).
> ~~Original finding:~~ Measured 2026-09-04. `cmd/realm-id/openapi.yaml` declares `info.version 0.38.0`;
> the issuer serves `0.44.0`. The path count matches (120 both sides), so the
> command TREE is probably unaffected — but that is an inference from one number,
> not a diff, and it is exactly the inference this repo's own convention warns
> against: the CLI derives its surface from the embedded spec at runtime, so a
> spec re-vendor is how a new verb arrives, and a stale spec is how one silently
> does not.
>
> What changed across those five versions is not audited here. At minimum
> `0.44.0` documents the `409 last_owner` on
> `PATCH /tenants/{id}/users/{uid}/status`, which the CLI currently describes as
> `200`-only.
>
> Not folded into the ADR-107 release that surfaced it: a five-version catch-up
> needs its own command-tree diff (`realm-id --help` before/after, per the repo
> convention), and smuggling it into an unrelated release is how an unreviewed
> surface change ships.
>
> **Do this as: re-vendor, diff the command tree, then tag.** In that order.

> ~~**Surface token expiry in `realm-id auth whoami`**~~ — **RESOLVED
> 2026-08-21, but NOT as asked.** `sessionHint` names the cause and
> `realm-id auth login` on stderr for the three session-lifecycle codes; stdout
> stays pure JSON.
> **The countdown was not built, for three reasons, and the third was
> MEASURED.** (1) The bearer is ADR-060's opaque id, not a JWT — nothing to
> decode. (2) `POST /auth/device/token` hands the CLI no expiry, so it was
> cross-repo, not CLI-only. (3) **The symptom no longer reproduces**: against a
> live stack with `access_ttl_seconds` compressed to 1s (positive control: the
> BFF's `/token` reported a 1-second `expires_at`, because a stored-but-unapplied
> knob would have made the test vacuous), a passthrough call 5s after login
> returned `200` — the BFF self-heals an expired access JWT. The partner's ~38 minutes
> was most likely the self-heal being dead on arrival, fixed 2026-07-01, two days
> after their report. Likely explanation, not a finding: 15m ≠ 38m.
> Four mutations; **two initially survived and the gap was in the TESTS** — every
> case moved status and code together, so the suite could not tell which the code
> read. Rationale: `DECISIONS.md` 2026-08-21. Original entry:
>
> **Carried lesson from the approve-side-error item** (record purged 2026-08-09
> per this file's "open work only" rule; full account in `Realm-ID/project`'s
> `DECISIONS.md` 2026-08-06). It had been DONE for five weeks and three TODO
> files said otherwise, because **every layer was tested only against a
> hand-written stub of the next one** — `TestAuthLogin_ApprovalFailed` writes the
> BFF's JSON envelope *inside the test*, so it passes whether or not the real BFF
> emits that shape. Nothing observed the seam, so the honest reading of the tree
> was the pessimistic one. The 201-vs-200 bug lived in that same seam and was
> found in production. When this CLI's behaviour depends on another repo's wire
> shape, the test that proves it must put a real server on the other end.

## Two "Broken today" items closed 2026-12-15

- **Expose `realm-id messaging` (ADR-115).** Already shipped in `v0.5.0` (2026-10-19); the open item was stale.
- **README from-source install line.** Run from a clean folder: Go refuses it. Replaced with clone and build in `v0.10.2`; see `DECISIONS.md` 2026-12-15.

## ~~CI runs NO tests at all~~ — **RESOLVED 2026-09-05**

Until 2026-09-05, `release.yml` ran `changelog-hygiene.sh` and `goreleaser
release`, and nothing in `.github/` or `.goreleaser.yaml` invoked `go test`.
**This repo's test suite had never gated anything.**

It stopped being theoretical on 2026-09-05: the `queryParamLabel` regression
test added that day (`cmd/realm-id/commands_test.go`) exists specifically so a
future refactor cannot silently relabel a write-side flag as a read filter —
and it would never have run. A test that no runner executes is not a gate; it
is a comment that takes longer to write.

Note also that "run it the way CI runs it" **was** a NULL instruction on this
repo and silently produced a false green for anyone who followed it. That
phrasing is correct guidance everywhere else in the workspace, which is exactly
what made it dangerous here. It is now true here as well.

**Fixed 2026-09-05** by `.github/workflows/tests.yml`: gofmt, `go build`,
`go vet`, `go test -race`, on push-to-main + pull_request + workflow_dispatch.
Go `1.23`, matching `release.yml` and `go.mod` rather than the issuer's `1.26` —
the gate must compile what goreleaser actually ships.

Two choices worth keeping:

* **The release is gated too, not just the branch.** `tests.yml` also declares
  `workflow_call`, and `release.yml`'s `goreleaser` job now `needs: [changelog,
  test]`, invoking that same workflow against the TAGGED tree. Without it the
  `paths-ignore: '**.md'` filter would reproduce the issuer's hole — that repo
  tags a docs-only CHANGELOG commit, so the tagged SHA got no run and two
  releases were promoted on a guessed verdict. Invoking the workflow rather
  than copying its steps means a release can never be gated by a weaker check
  than a routine commit is.
* **`-race` and `gofmt` were measured clean BEFORE being added**, not assumed:
  0 races over the one package in 21.2s, and `gofmt -l cmd` empty. Ratcheting
  either one in while it is red is an open-ended debugging session; while it is
  green it is one line.

Note the concurrency group carries a literal `tests-` prefix: under
`workflow_call`, `github.workflow` resolves to the CALLER's name, so without it
the group would collide with `release.yml`'s own — which sets
`cancel-in-progress: false` on purpose where this one sets `true`.

> **FIXED 2026-08-06 — `platforms set-config` bound to GET or PATCH at random.**
> `actionVerb` keyed on the trailing path segment alone, so the GET and the
> PATCH on `/platforms/{id}/config` derived the same `(group, verb)`. Their path
> params are equal in number, so `buildCommands`' "fewest params wins" tie-break
> could not separate them either and kept whichever came first out of a
> RANDOMIZED Go map iteration. Same binary, same spec, different answer per run;
> a run that bound GET would accept the operator's values and issue a read.
> Now method-aware (`get-config` / `set-config`), which renames nothing else —
> `config` is the only action segment in the spec with more than one non-DELETE
> method. Guarded by `TestBuildCommandsIsDeterministic`, which rebuilds the tree
> 51× and derives its subject list from the SPEC rather than from a hand-written
> list of known collisions. RCA in `DECISIONS.md` 2026-08-06.
>
> **The near-miss worth keeping:** this was found while diffing the command tree
> before re-vendoring the spec — not by a test, and not by anyone using the
> command. A 50/50 binding presents to a user as "it worked yesterday".

> **FIXED 2026-08-05 — "Service mode does not work against the issuer."**
> `resolveCredential` now performs the ADR-051 exchange
> (`POST /auth/login {grant_type: platform_api_key}`) and bears the returned
> platform JWT; the raw `rk_live_...` is never sent as a bearer. Cached per
> PROCESS, not persisted — ADR-089 returns no refresh token on this lane, so the
> key is the renewable credential and a JWT on disk would be a second bearer at
> rest for no gain. The README's "it uses that platform key" line is corrected in
> the same change.
>
> **The finding worth keeping: the old test was PROTECTING the bug.**
> `TestResolveCredential` asserted `bearer == "rk_live_1"` — it restated the
> implementation, so it passed for exactly as long as service mode was broken and
> would have failed the moment anyone fixed it. Nothing had ever put a server on
> the other end of service mode. The replacement asserts the CONTRACT against an
> httptest issuer (exchange path, grant type, no Authorization on the bootstrap
> call, bearer is the JWT and explicitly NOT the raw key, no re-exchange) and is
> mutation-verified. RCA in `DECISIONS.md` 2026-08-05.
>
> This does NOT close "the CLI can act as the BFF" (root `TODO.md`): presenting
> the ADR-088 escort bearer plus a forwarded `X-User-Token` for on-behalf calls
> is still unbuilt. Service mode now works for platform-authority commands.

*(No open chores. The `gofmt -l` violation on `cmd/realm-id/main.go` was verified
clean 2026-07-28 and the item was removed; this line goes at the next sweep.)*

> ~~**The vendored `cmd/realm-id/openapi.yaml` is two spec versions stale**~~ —
> **CLOSED 2026-08-25.** Re-vendored `0.30.0` → `0.32.0` via `go generate ./...`.
> **The command tree did not move: the before/after dump is byte-identical.**
>
> **Two of the item's own premises were STALE when it was closed.** It says
> "declares `0.24.0` while the issuer is at `0.26.0`" — measured 2026-08-24, but
> commits `fc2ce2d`/`ea3b58d`/`06b5f20` had already carried the vendored copy to
> `0.30.0`. The drift claim survived (two versions), the numbers did not.
> Second: `scopes rename` was already generating, from `0.30.0` (`06b5f20`) —
> §F and §G did not land together.
>
> **The whole `0.30.0` → `0.32.0` bump adds ONE path**,
> `POST /platforms/{id}/scopes/remove` (ADR-097 §G). The other ~200 diff lines
> are schemas and prose (`RemoveScopeRequest`/`Response`, the ADR-084 §7
> amendment on an empty `permissions_cap`). **No existing operation changed
> method, path, params or body** — the half of the diff that would have been
> dangerous, and the half nobody thinks to check.
>
> ~~**The new operation is FILTERED, not exposed** (ADR-062 §5)~~ —
> **OVERTURNED THE SAME DAY by owner decision (2026-08-25). It ships as
> `realm-id scopes remove`.** The §5 reading above is correct and is kept
> verbatim, because it is the COST of the decision, not a mistake: the op is
> irreversible by its own description, under `on_empty=revoke` bulk-revokes keys
> this binary cannot re-mint (ADR-097 §E filters the mint), and `?dry_run=true`
> is opt-in — the soft-gate shape §5 is explicitly "stronger than".
> **What the filter overlooked:** it never removed the capability, only the safe
> path to it. `realm-id api POST …/scopes/remove --json …` was always reachable,
> so filtering the typed verb left an operator hand-rolling the request that
> decides whether live credentials get revoked — and the dry-run preview is the
> ONLY surface that can report which keys a removal would uncap (`emptied` is a
> row list; the 409 envelope carries no payload).
> Recorded as an **amendment to ADR-062 §5**, not a bypass:
> `issuer/docs/adr/062-agent-cli-and-device-flow-auth.md` § *Amendment
> (2026-08-25)* (issuer `2855c0d`). `remove` joins `actionVerb` so the op derives
> as `scopes remove` rather than the bogus top-level `remove create` it defaults
> to. `TestScopeRemoveIsExposedAsScopesRemove` pins the exposure, the GROUPING,
> the `--dry-run` flag, and re-asserts that delete / signing-key rotate /
> suspend / owner-transfer stay filtered, so a widening must be deliberate.
> Both mutations verified. Full reasoning in `DECISIONS.md` 2026-08-25.
>
> **"Nothing detects the drift" is now false.**
> `TestTopLevelResourceGroupsAreReviewed` pins the set of resource groups the
> binary exposes and fails on any addition OR removal, so a future re-vendor
> that grows a command cannot land unreviewed. It is deliberately a
> hand-maintained list: its only failure mode is going RED, which forces the
> review. Mutation-verified in both directions, as is
> `TestScopeRemoveIsFilteredButRenameSurvives`.
>
> **The version-comparison check the item asked for was NOT built**, and the
> reason is worth keeping — see the open item below.

> ~~**Fourteen commands are mis-derived as top-level "resources" whose verb is
> `create`**~~ — **CLOSED 2026-08-28**, in the one deliberate pass this item
> asked for. All of them derive as `<parent collection> <action>` now:
> `revoke create` → `service-accounts revoke`, `import create` → `users import`,
> and so on for `deactivate`, `delink`, `disable`, `enable`, `hand-back`,
> `leave`, `request`, `reset-handle`, `revoke-all`, `tenant-choice`, plus
> `pending list` → `domains list-pending` (a filtered list, named like
> `list-mine`). Old → new in full: `CHANGELOG.md` *Unreleased*; reasoning + RCA
> in `DECISIONS.md` 2026-08-28.
>
> **The count in the heading was wrong in two directions, and the correction is
> the finding.** Thirteen bogus GROUPS shipped, not fourteen — but sixteen spec
> operations were affected, because `disable`, `enable` and `revoke` each appear
> under two parents. Named after the segment instead of the parent, those pairs
> COLLIDED, and `buildCommands`' "fewest path params wins" tie-break resolved
> each by discarding one operation. `roles disable`, `roles enable` and
> `sessions revoke` were not misnamed, they were **ABSENT**, and no test looked
> at `dropped`. A missing allowlist entry deleted a capability, it did not just
> mis-spell one. The tree goes 94 commands / 44 groups → 97 / 35.
>
> **What actually changed is the default, not the list.** `actionVerb` gained
> the thirteen segments, but the durable half is that an unclassified trailing
> segment now yields NO command instead of a guessed one, and
> `TestEverySpecSegmentIsClassified` — subject list derived from the embedded
> spec, with a positive control because "empty" is its pass condition — goes red
> while any segment is unclassified. `TestTopLevelResourceGroupsAreReviewed` had
> been *pinning* all thirteen with a "not endorsed" comment since 2026-08-25:
> the guard worked, there was simply no rule for it to fail against, so the
> defect looked exactly like a decision.
>
> Verified: `go test ./... -count=1` green (45 tests, 0 failures), `gofmt -l .`
> and `go vet ./...` clean, tree diffed before/after. Five mutations, all caught
> — dropping `revoke` from `actionVerb`; `pending` → `pending` instead of
> `list-pending`; **deleting the unclassified-skip branch** (caught only by
> `TestUnclassifiedTrailingSegmentIsSkippedNotInvented`, which is why that
> synthetic-path test exists); dropping `permissions` from
> `listOnlyCollections`; making the derived collection set empty.
>
> **NOT released.** Every rename breaks a script written against any of the
> fourteen existing tags; tagging is a separate deliberate act.

> ~~**`cli/CHANGELOG.md` does not exist**~~ — **CLOSED 2026-08-28.** Written,
> going forward only. It opens by saying so: the pre-existing tags are not
> backfilled, and the file states why in its own text rather than leaving the
> gap to be discovered. The first entry is the *Unreleased* command-rename break
> above. Both pointers (`DECISIONS.md`'s header, this file's preamble) are now
> true as written, so neither needed correcting.
>
> **The item's own count was stale: there are FOURTEEN tags, not twelve** —
> `v0.2.0`–`v0.2.11`, `v0.3.0`, `v0.3.1`. It was written before the two `v0.3.x`
> releases and never revised, which is the argument against backfilling from
> memory stated by an item that was itself a memory. Recorded in the changelog's
> preamble rather than silently corrected.


## `setup/action.yml` provider input and README verb coverage

> **CLOSED 2026-12-06.** The `provider` input and `INPUT_PROVIDER` env were removed (no `--provider` flag exists); README now lists the missing verbs, guarded by `cmd/realm-id/docs_verbs_test.go`. See `DECISIONS.md` 2026-12-06. Original items, verbatim:

- [ ] **`setup/action.yml`: the `provider` input and `INPUT_PROVIDER` env feed no command**. `auth workload` has no `--provider`; drop the input or give the flag a meaning, and fix the input's description.
- [ ] **`README.md` / `cmd/realm-id/error-reference.md` do not list the new verbs**: `platform-keys revoke`, `--out`, `tenants set-owner|delete`, `user-api-keys update`. `cmd/realm-id/commands.go` `isPersonOnlyVerb` is a stopgap until person-only verbs are derived from the spec.

## `release.yml` pin pushed after the release was published

> **CLOSED 2026-12-11.** goreleaser now creates the release as a draft, the `pin` job pushes with a bounded retry, and a `publish` job publishes the draft only after the pin succeeded; guarded by `scripts/test_release_workflow.py`. See `DECISIONS.md` 2026-12-11. Original item, verbatim:

- [ ] `.github/workflows/release.yml` (`pin` job): the pin commit is pushed to `main` AFTER goreleaser has published the release. If that push fails, the release has no pin, so `setup/` and `install.sh` refuse it while `latest` already points at it, and nothing retries or alerts. Write the pin before publishing (draft release, pin on main, then publish), or fail the job loudly and retry the push.

## Vendored spec pin freshness warning

> **CLOSED 2026-12-11.** `scripts/pin-freshness.sh` (`make pin-freshness`, self-tested in `make self-test`) WARNs, never fails, when `ISSUER_CONTRACT`'s `issuer_tag` is behind the issuer's newest tag. A re-vendor itself stays a separate decision. See `DECISIONS.md` 2026-12-11. Original entry:

- [ ] **The vendored spec pin is verified REAL and CONSISTENT, never CURRENT —
      and it is drifting right now.** ⚠️ **RE-SCOPED 2026-09-18.** The
      mechanism half of this item SHIPPED: `scripts/revendor-spec.sh` and
      `cmd/realm-id/spec_contract_test.go` both exist on `cli/main`, so the vendor
      is now pinned to an issuer RELEASE TAG with an `ISSUER_CONTRACT` pin and a
      contract test — no more `//go:generate cp` out of a sibling working tree.
      **What is still missing is the FRESHNESS check**, and it is not hypothetical:
      the root `scripts/issuer-pin-parity.py` verifies the pin is real and
      self-consistent but has no notion of *newest* (re-checked 2026-10-17: no
      newest/behind/WARN logic in it). The pin drifted to `v0.121.1` against an
      issuer at `v0.125.0` once with nothing reporting it; as of 2026-10-17 it was
      re-pinned by hand to `v0.137.0` (`129f7e1`), current — by hand, not by a check.
      Add a WARN (not a hard fail — a lagging pin is a decision, a silent one is
      not) when the pinned tag is behind the issuer's newest.
      ⚠️ **Note the shipped binary predates all of this**: `cli` is tagged
      `v0.3.7` and `main` is 8 commits ahead, so the revendor machinery is
      FIXED-ON-MAIN-BUT-UNRELEASED. Do not read it as live.

## Step-up flow and `mfa_registration_required`

> **CLOSED 2026-12-11.** `stepUpCall` (`cmd/realm-id/step_up.go`) now branches on `mfa_registration_required`: no TOTP prompt, no verify, a message to enrol in the console. In-CLI enrolment is NOT built. See `DECISIONS.md` 2026-12-11. Original entry:

- [ ] `cli/cmd/realm-id/step_up.go` — the step-up flow cannot enrol: `stepUpCall` treats any 412 with a token as a TOTP challenge and never branches on `mfa_registration_required`, so an administrator with no second factor is asked for a code they cannot have; enrol via the console first (opened 2026-11-14, doc-review 3 finding 4).
