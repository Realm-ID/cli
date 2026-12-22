# Decisions — Realm-ID/cli

Rationale log for the `realm-id` CLI. WHAT-shipped lives in git/CHANGELOG; this
file records WHY. See the root `Realm-ID/project` DECISIONS.md for cross-cutting
context.


## Index

60 entries. Newest first.

- [2026-12-22 — Expose me search and tenants code; red main RCA (issuer v0.161.0 re-vendor)](#2026-12-22--expose-me-search-and-tenants-code-red-main-rca-issuer-v01610-re-vendor)
- [2026-12-16 — `roles list --tenant` reads the per-tenant role list (owner ruling)](#2026-12-16--roles-list---tenant-reads-the-per-tenant-role-list-owner-ruling)
- [2026-12-16 — Embedded issuer spec v0.154.0 -> v0.159.0; the per-tenant role list gets no command yet (v0.10.3)](#2026-12-16--embedded-issuer-spec-v01540---v01590-the-per-tenant-role-list-gets-no-command-yet-v0103)
- [2026-12-16 — A release tag counts only CI runs on main (owner ruling)](#2026-12-16--a-release-tag-counts-only-ci-runs-on-main-owner-ruling)
- [2026-12-15 — The gofmt check passed when gofmt itself failed (RCA)](#2026-12-15--the-gofmt-check-passed-when-gofmt-itself-failed-rca)
- [2026-12-15 — README from-source install never worked; partner names reworded; v0.10.2 is the first release through the tag gate (RCA)](#2026-12-15--readme-from-source-install-never-worked-partner-names-reworded-v0102-is-the-first-release-through-the-tag-gate-rca)
- [2026-12-15 — Script tests: pin-freshness selftest needs its own git identity (RCA)](#2026-12-15--script-tests-pin-freshness-selftest-needs-its-own-git-identity-rca)
- [2026-12-15 — Public repo: suites run in GitHub CI, the pre-push hook keeps the lint checks, a release tag needs a green run](#2026-12-15--public-repo-suites-run-in-github-ci-the-pre-push-hook-keeps-the-lint-checks-a-release-tag-needs-a-green-run)
- [2026-12-15 — Re-vendor workflow-preflight: calls check on by default, vendored tests wired into self-test](#2026-12-15--re-vendor-workflow-preflight-calls-check-on-by-default-vendored-tests-wired-into-self-test)
- [2026-12-12 — CI runners pinned to ubuntu-24.04 (owner ruling)](#2026-12-12--ci-runners-pinned-to-ubuntu-2404-owner-ruling)
- [2026-12-11 — Pin freshness WARN; step-up stops on mfa_registration_required (RCA)](#2026-12-11--pin-freshness-warn-step-up-stops-on-mfa_registration_required-rca)
- [2026-12-11 — Release is a DRAFT until its pin is on main (RCA)](#2026-12-11--release-is-a-draft-until-its-pin-is-on-main-rca)
- [2026-12-10 — Adopt reusable-workflows v6.9.0 (F-052..F-055): re-vendor preflight, enforce the caches check](#2026-12-10--adopt-reusable-workflows-v690-f-052f-055-re-vendor-preflight-enforce-the-caches-check)
- [2026-12-06 — Setup action drops the unused provider input; README verb coverage is tested](#2026-12-06--setup-action-drops-the-unused-provider-input-readme-verb-coverage-is-tested)
- [2026-12-03 — Issuer v0.154.0 re-vendor exposes the ADR-126 passkey admin commands](#2026-12-03--issuer-v01540-re-vendor-exposes-the-adr-126-passkey-admin-commands)
- [2026-11-25 — Ruling 64: federation-binding create/revoke split out of the BFF step-up list; person-only locally](#2026-11-25--ruling-64-federation-binding-createrevoke-split-out-of-the-bff-step-up-list-person-only-locally)
- [2026-11-23 — auth workload keeps a person session and defaults the audience; step-up routes apply to every verb](#2026-11-23--auth-workload-keeps-a-person-session-and-defaults-the-audience-step-up-routes-apply-to-every-verb)
- [2026-11-19 — doctor mints through /auth/token; saveConfig always tightens the mode](#2026-11-19--doctor-mints-through-authtoken-saveconfig-always-tightens-the-mode)
- [2026-11-19 — CLI builds the five ADR-119 § 6 verbs; the partner rotation template runs a line the CLI accepts](#2026-11-19--cli-builds-the-five-adr-119--6-verbs-the-partner-rotation-template-runs-a-line-the-cli-accepts)
- [2026-11-19 — federation-bindings revoke allowed through the delete filter](#2026-11-19--federation-bindings-revoke-allowed-through-the-delete-filter)
- [2026-11-03 — workflow-parity PIN_DRIFT: split the Go 1.23 minimum leg into its own job (RCA)](#2026-11-03--workflow-parity-pin_drift-split-the-go-123-minimum-leg-into-its-own-job-rca)
- [2026-11-03 — Re-vendor issuer v0.147.0 / spec 0.66.0 to match api v0.47.0 (device-login release)](#2026-11-03--re-vendor-issuer-v01470--spec-0660-to-match-api-v0470-device-login-release)
- [2026-11-02 — Dealer splits mod λ (SPEC §14.14); the CLI keeps its own dealer, held to vendored shared vectors](#2026-11-02--dealer-splits-mod-λ-spec-1414-the-cli-keeps-its-own-dealer-held-to-vendored-shared-vectors)
- [2026-11-01 — Hide split-signing and installation pass routes from the generated tree (re-vendor v0.144.0)](#2026-11-01--hide-split-signing-and-installation-pass-routes-from-the-generated-tree-re-vendor-v01440)
- [2026-10-30 — R41 CLI: config set tenant answers MFA; stepUpCall adopts the verified session (RCA)](#2026-10-30--r41-cli-config-set-tenant-answers-mfa-stepupcall-adopts-the-verified-session-rca)
- [2026-10-29 — E6: split-signing CLI built — BFF-only sessions, own crypto, exit 6/8/9](#2026-10-29--e6-split-signing-cli-built--bff-only-sessions-own-crypto-exit-689)
- [2026-10-27 — W0b: planned CLI docs follow R60-R76 (human-only verbs, exit 6/7 for G19)](#2026-10-27--w0b-planned-cli-docs-follow-r60-r76-human-only-verbs-exit-67-for-g19)
- [2026-10-27 — Planned key-session docs follow R55-R58](#2026-10-27--planned-key-session-docs-follow-r55-r58)
- [2026-10-27 — Split signing and BFF-only CLI: planned docs first, vendored error reference untouched](#2026-10-27--split-signing-and-bff-only-cli-planned-docs-first-vendored-error-reference-untouched)
- [2026-10-21 — goreleaser's Go 1.23 is a declared per-job override, not drift](#2026-10-21--goreleasers-go-123-is-a-declared-per-job-override-not-drift)
- [2026-10-20 — Fleet par: todo-hygiene and workflow-preflight vendored; actionlint installed from a checksummed tarball](#2026-10-20--fleet-par-todo-hygiene-and-workflow-preflight-vendored-actionlint-installed-from-a-checksummed-tarball)
- [2026-10-19 — proof and invitation resend exposed in the CLI (owner ruling)](#2026-10-19--proof-and-invitation-resend-exposed-in-the-cli-owner-ruling)
- [2026-10-17 — 2026-10-17 — messaging exposed in the CLI; secrets by stdin or hidden prompt, never a flag](#2026-10-17--2026-10-17--messaging-exposed-in-the-cli-secrets-by-stdin-or-hidden-prompt-never-a-flag)
- [2026-10-15 — Embedded issuer spec re-pinned to v0.136.0 (custom_claims and viewer removed); the command tree does not move](#2026-10-15--embedded-issuer-spec-re-pinned-to-v01360-custom_claims-and-viewer-removed-the-command-tree-does-not-move)
- [2026-10-15 — Embedded issuer spec re-pinned to v0.135.2 (v0.135.1 was burned); the command tree does not move](#2026-10-15--embedded-issuer-spec-re-pinned-to-v01352-v01351-was-burned-the-command-tree-does-not-move)
- [2026-10-14 — explain: error codes answered from an embedded, commit-pinned sdk error reference](#2026-10-14--explain-error-codes-answered-from-an-embedded-commit-pinned-sdk-error-reference)
- [2026-10-14 — helper commands: doctor exit 3 for incomplete, common JSON envelope, critic fixes](#2026-10-14--helper-commands-doctor-exit-3-for-incomplete-common-json-envelope-critic-fixes)
- [2026-10-14 — doctor: key proven by exchange + verify; health asserts the body; realm is explicit](#2026-10-14--doctor-key-proven-by-exchange--verify-health-asserts-the-body-realm-is-explicit)
- [2026-10-14 — plan-import: offline bulk-import validation derived from the handler](#2026-10-14--plan-import-offline-bulk-import-validation-derived-from-the-handler)
- [2026-10-14 — verify-token: configured issuer picks the JWKS host, never the token](#2026-10-14--verify-token-configured-issuer-picks-the-jwks-host-never-the-token)
- [2026-10-13 — Embedded issuer spec re-pinned to v0.134.0; users password-reset is a typed command](#2026-10-13--embedded-issuer-spec-re-pinned-to-v01340-users-password-reset-is-a-typed-command)
- [2026-09-06 — the spec is vendored from a release tag, because a wrong vendor here is a wrong program](#2026-09-06--the-spec-is-vendored-from-a-release-tag-because-a-wrong-vendor-here-is-a-wrong-program)
- [2026-09-05 (latest) — a local `make check` before `git push`, not just a CI verdict after it](#2026-09-05-latest--a-local-make-check-before-git-push-not-just-a-ci-verdict-after-it)
- [2026-09-05 (later) — the test suite gated nothing, and the release is now gated by the same workflow as a commit](#2026-09-05-later--the-test-suite-gated-nothing-and-the-release-is-now-gated-by-the-same-workflow-as-a-commit)
- [2026-09-05 — every query flag is labelled "(filter)", including a safety-guard override](#2026-09-05--every-query-flag-is-labelled-filter-including-a-safety-guard-override)
- [2026-09-05 — re-vendor to 0.46.0: the ADR-101 seat guard reaches `role-templates update`](#2026-09-05--re-vendor-to-0460-the-adr-101-seat-guard-reaches-role-templates-update)
- [2026-09-04 — re-vendor to 0.44.0: a six-release catch-up that moved nothing in the command tree](#2026-09-04--re-vendor-to-0440-a-six-release-catch-up-that-moved-nothing-in-the-command-tree)
- [2026-08-30 — re-vendor to 0.37.0: a new resource group, exposed on purpose](#2026-08-30--re-vendor-to-0370-a-new-resource-group-exposed-on-purpose)
- [2026-08-30 — re-vendor to 0.36.0: the ADR predicted a resource would disappear, and the binary says otherwise](#2026-08-30--re-vendor-to-0360-the-adr-predicted-a-resource-would-disappear-and-the-binary-says-otherwise)
- [2026-08-28 — thirteen action segments were top-level "resources" with a `create` verb; the derivation now refuses to guess](#2026-08-28--thirteen-action-segments-were-top-level-resources-with-a-create-verb-the-derivation-now-refuses-to-guess)
- [2026-08-27 — re-vendor to 0.33.0: the command tree moves in BOTH directions, and the §5 amendment loses its subject](#2026-08-27--re-vendor-to-0330-the-command-tree-moves-in-both-directions-and-the-5-amendment-loses-its-subject)
- [2026-08-25 (later+1) — the 9.7 MB binary is untracked, and the ignore pattern the TODO proposed is a trap](#2026-08-25-later1--the-97-mb-binary-is-untracked-and-the-ignore-pattern-the-todo-proposed-is-a-trap)
- [2026-08-25 (later) — the refusal was overturned the same day, and the reasoning against it is kept](#2026-08-25-later--the-refusal-was-overturned-the-same-day-and-the-reasoning-against-it-is-kept)
- [2026-08-25 — re-vendor the spec to 0.32.0; the one new operation is REFUSED entry, and the command tree does not move](#2026-08-25--re-vendor-the-spec-to-0320-the-one-new-operation-is-refused-entry-and-the-command-tree-does-not-move)
- [2026-08-21 — `whoami` names the remedy; the countdown it asked for was both impossible and aimed at a fixed bug](#2026-08-21--whoami-names-the-remedy-the-countdown-it-asked-for-was-both-impossible-and-aimed-at-a-fixed-bug)
- [2026-08-06 — re-vendor the spec to 0.24.0; `platforms describe` costs a `cp`](#2026-08-06--re-vendor-the-spec-to-0240-platforms-describe-costs-a-cp)
- [2026-08-06 — `platforms set-config` bound to GET or PATCH at random, per run](#2026-08-06--platforms-set-config-bound-to-get-or-patch-at-random-per-run)
- [2026-08-05 — service mode never worked, and the test was holding it that way](#2026-08-05--service-mode-never-worked-and-the-test-was-holding-it-that-way)
- [2026-07-24 — Re-sync vendored spec for owner-required tenant create (ADR-073 Amendment C)](#2026-07-24--re-sync-vendored-spec-for-owner-required-tenant-create-adr-073-amendment-c)
- [2026-07-10 — Cover the device-login "approval-failed" poll branch](#2026-07-10--cover-the-device-login-approval-failed-poll-branch)

## 2026-12-22 — Expose me search and tenants code; red main RCA (issuer v0.161.0 re-vendor)

Symptom: CI was red on main at a85a19c (run 50996391960): `TestTopLevelResourceGroupsAreReviewed: NEW resource group "search" reached the binary` and `TestEverySpecSegmentIsClassified: trailing path segments the derivation cannot classify: [code]`.

Root cause: the issuer v0.161.0 re-vendor added `GET /me/search` and `PUT /tenants/{id}/code`. The review tests require an explicit decision for every new group or segment, and none had been made.

Why it wasn't caught: cli tests run only in CI (public repo), and the pre-push hook ran only the 8 fast prepush checks.

Fix (owner ruling 2026-12-22 07:12, expose both): `realm-id me search` (read-only; `--q`, `--limit`) and `realm-id tenants code` (sets an organization's company code once, ADR-128; cannot be changed afterwards). `code` is an `actionVerb` case. `search` is a PATH-AWARE case in `deriveCommand` (GET, exactly `/me/search`), not an `actionVerb` case: that would also have moved `GET /admin/search`, the shipped reviewed group `admin search`, onto `admin`. Dispatcher ruling 29: renaming a shipped command is a decision nobody made. `/admin/search` has a positive-control row in the derivation table. ADR-062 section 5 is the DELETE filter, so the PUT needs no confirmation.

Prevention: run `go test ./cmd/realm-id -run 'TestTopLevelResourceGroupsAreReviewed|TestEverySpecSegmentIsClassified|TestVendoredSpec'` in Docker after every spec re-vendor. Proposal, script NOT changed: `scripts/revendor-spec.sh`'s 'Next:' hint could run that command automatically.

## 2026-12-16 — `roles list --tenant` reads the per-tenant role list (owner ruling)

- **Why.** Owner ruling 2026-12-16 on the name parked in the v0.10.3 entry below. An organization's owner may read `GET /tenants/{id}/roles` but not the platform's roles, so `roles list` was no use to them.
- **How.** The collision rule is unchanged: the platform route keeps `roles list`. `tenantVariants` in `spec.go` is a reviewed list, with one entry today, that attaches the dropped tenant route to the chosen command. The other collisions (for example `identity-providers list`) are not opted in: each needs its own ruling.
- **Only the flag selects it.** A tenant saved in config does not: login can save one automatically, so reading config would silently change what `roles list` returns for existing users.
- **Ambiguous input exits 2.** `--tenant` with `--platform` or `--id` names two lists, and an empty `--tenant` (an unset shell variable) must not fall back to the saved tenant or to the platform's roles.
- **Released as `v0.11.0` (owner, 2026-12-16).** Minor, not patch: a new flag, and `--tenant` with `--platform` now exits 2 where it was ignored.

## 2026-12-16 — Embedded issuer spec v0.154.0 -> v0.159.0; the per-tenant role list gets no command yet (v0.10.3)

- **Why.** Owner ruling 2026-12-16: update the built-in spec to the live issuer release and release the CLI. A new command that needs a naming choice is parked, not guessed.
- **What moved.** One new path, `GET /tenants/{id}/roles`; the rest of the diff is description and error-answer text. The help of the root, nine resource groups and the `tenants` verbs is identical before and after.
- **The new path has no command.** It derives `roles list`, which `GET /platforms/{id}/roles` already holds; the collision rule keeps the platform route (20 of 20 runs bind it). It is reachable with `realm-id api`. A command for it needs a name (for example `roles list --tenant`), so it waits for the owner; filed in `TODO.md`.

## 2026-12-16 — A release tag counts only CI runs on main (owner ruling)

- **Why.** `scripts/require_green.py` counted a manual run from ANY branch. Someone could start CI by hand on an unmerged branch, get green, and push a release tag on a commit nobody merged.
- **Decision (owner, 2026-12-16).** A run counts only when it ran on `main`, by push or by hand. A hotfix is merged before it is tagged.
- **Also fixed.** A JSON list from `gh` printed a traceback; it is now "cannot verify" (exit 2). It refused before too.
- Tests first, 4 seen red. The same file and tests are in sdk.

## 2026-12-15 — The gofmt check passed when gofmt itself failed (RCA)

- **Symptom.** `make gofmt` exits 0 on a Go file with a syntax error. Found in review of the same target in sdk.
- **Root cause.** `unformatted=$$(gofmt -l cmd); if ...` drops gofmt's exit status. A syntax error goes to stderr, the list on stdout is empty, and empty reads as clean.
- **Why it wasn't caught.** The test covered a formatted and an unformatted file, never a broken one. `vet` and the build still stop a broken file that they compile, so nothing bad is known to have passed.
- **Fix.** `|| exit 1` after the substitution.
- **Prevention.** The test now also writes a file with a syntax error and requires a failure (seen red first). Same fix and test in sdk.

## 2026-12-15 — README from-source install never worked; partner names reworded; v0.10.2 is the first release through the tag gate (RCA)

- **Symptom.** `go install github.com/Realm-ID/cli/cmd/realm-id@latest`, the README's "From source" line, exits 1: "module declares its path as: realmid.dev/cli but was required as: github.com/Realm-ID/cli". Run from a clean folder on 2026-12-15.
- **Root cause.** `go.mod` names the module `realmid.dev/cli`. Go refuses an install under any other path.
- **Why it was not caught.** Nothing ran or checked the README's install lines; the mismatch was only suspected from reading the two files.
- **Fix.** The README clones the repo and runs `go build`. Renaming the module would also fix it, but that is a wider change and an owner decision, so it was not made here.
- **Prevention.** `TestReadmeFromSourceInstallWorks` fails when the README shows a `go install` path that `go.mod` does not declare. It was red before the fix.
- **Partner names.** This repo is public, so lines that named a partner or its private files now say "a partner". The dates and facts are unchanged. Older commits still contain the names.
- **Why release now, with no command change (owner, 2026-12-15).** It is the first real run of the new release path, and the safest one: a fault found here can be fixed and tagged again.

## 2026-12-15 — Script tests: pin-freshness selftest needs its own git identity (RCA)

- **Symptom.** First CI run of the script tests (run 49520484595): `make script-tests` stopped with "Committer identity unknown", exit 128, and `all green` went red.
- **Root cause.** The `selftest` in `scripts/pin-freshness.sh` gave its throwaway repo an author for `git commit` but not for `git tag -a`, which also needs one. A laptop has a global git identity that filled the gap; a CI runner has none.
- **Why it was not caught.** The script tests had only ever run on laptops. And `scripts/pin-freshness_test.sh` discarded the selftest's exit status and looked only for `not ok` lines, so a selftest that crashed halfway counted as a pass.
- **Fix.** The tag command names its own identity.
- **Prevention.** `pin-freshness_test.sh` now runs the selftest with no git identity and fails on any non-zero exit. It was red before the fix. The other quick script tests pass with no identity too.

## 2026-12-15 — Public repo: suites run in GitHub CI, the pre-push hook keeps the lint checks, a release tag needs a green run

Why: owner rule 2026-12-14: a public repo runs its test suites in GitHub CI, not on the laptop. cli is public. Approved plan: `plans/2026-12-15-public-repos-ci-split.md` in the umbrella repo (cli is the pilot; the sdk follows after cli has released once through this path).
What replaces the local suites:
- The pre-push hook runs exactly `make prepush`: the lint checks (gofmt, vet, changelog order, workflow lint and parity, todo hygiene), the secret scan and the tag gate. No test suite. `make check` and `make ci` are stubs that fail and name `make prepush`.
- One `ci.yml` runs every suite (build, `go test -race`, the script tests, the gate tests, the secret-scan self-test) and ends in a job named `all green`, which fails unless every other job passed. It has no `paths-ignore`, so every push to main gets a full run on its last commit, CHANGELOG-only pushes included. `release.yml` calls it before publishing.
- The tag gate refuses a release tag unless `ci.yml` has finished green on that exact commit, the tag is annotated, and `make release-check` passes. A branch and a tag are never pushed together. The hook also refuses a branch push with uncommitted changes, or when the pushed commit is not the checked-out one, because the checks read the files on disk.
Working rule: main can be red for a few minutes after a push, because tests no longer run before it. A red main is fixed or reverted before any other work in this repo, and nothing is tagged, packed or deployed from a commit that is not green. A red run is cleared only by re-running that run or by a new commit.
The tag gate is its own commit, separate from the move of the suites, so it can be reverted alone if it proves wrong.
The release workflow's pin commit gets no CI run (GitHub starts no workflows for pushes made with the workflow token), so a tag on it is refused. The remedy is to start `ci.yml` by hand on main, then tag.
Changes an earlier decision: the 2026-11-03 entry above (Go 1.23 minimum leg as its own job) kept `test-min` with "identical steps". `test-min` no longer repeats gofmt and vet: they run once, on the current toolchain, in the lint checks. It still proves that the code builds and passes its tests on the go.mod minimum.
Supersedes the 2026-09-05 (latest) decision, "a local `make check` before `git push`": its premise (run the tests on the laptop before pushing) is replaced by this entry. The lint half of its argument still holds and stays in the hook. Its text is kept below as history.

## 2026-12-15 — Re-vendor workflow-preflight: calls check on by default, vendored tests wired into self-test

Why: the fleet re-vendor of workflow-preflight (pilot repo). The checker's `calls` stage now runs inside `lint` by default, and canonical fix 6ffd3a4b stops its self-tests turning the main repo bare when run from a worktree's pre-push hook.
What: re-vendored with the skill's vendor.sh (no hand edit). `make workflow-lint` already runs `lint`, so `calls` now runs on every `make check` and in the workflow-hygiene CI job with no gate edit. `make self-test` ran only test_workflow_preflight.py, so test_command_calls.py and test_hookaudit.py (vendored, never run before) were added to it. `scripts/__pycache__/` is already gitignored (`__pycache__/`) and no .pyc is tracked.
Evidence: make check rc=0 (528 + 199 + 61 vendored tests OK). `examined 1 calls (0 remote checked, 1 local left to actionlint), 0 callee contracts`: the one call is release.yml `test` -> ./.github/workflows/tests.yml, a local call that carries no `with:`; cli calls no remote reusable workflow, so the count of remote calls is 0 by construction, not by a miss. No negative control was possible (no covered call has a `with:` key to misspell). CI does not run `make self-test`; the vendored tests run on the laptop gate only.
Hand-written call-shape tests: none found that the new check replaces (scripts/test_release_workflow.py pins release job ordering, a different property; kept).

## 2026-12-12 — CI runners pinned to ubuntu-24.04 (owner ruling)

Owner ruling 2026-12-12 (root `DECISIONS.md`, post-release rulings): pin the six service/client repos the way root was pinned. 10 `runs-on: ubuntu-latest` lines in 5 workflow files are now `ubuntu-24.04`; 0 remain. Why: `ubuntu-latest` moves without notice. When it moved to Ubuntu 26.04 in 2026-11, Playwright refused to install and docker `.Id` changed meaning, and two root release pairs burned. A pinned label changes only when we change it. The `printf … ubuntu-latest` line in `workflow-hygiene.yml` is a canary fixture and stays. No repo guard was added, because the vendored preflight does not flag a plain `ubuntu-latest` job. Root asked devops for a canonical check.

## 2026-12-11 — Pin freshness WARN; step-up stops on mfa_registration_required (RCA)

Two items from the 2026-12-11 triage.

**Pin freshness (cli-3).** `scripts/pin-freshness.sh` compares `issuer_tag` in `cmd/realm-id/ISSUER_CONTRACT` with the newest issuer release tag (`gh api` first, then `git ls-remote` in a sibling checkout, then that checkout's local tags) and prints `WARN` when behind, `skip` when no source answers (never a false "ok"). It always exits 0: a lagging pin is a decision, a silent one is the defect. Run it with `make pin-freshness`; its self-test is in `make self-test`; `make release-check` runs it too, so every release prints the drift. It is not in `make check`, because it reads the network and `preflight-parity` ties `check` to CI. Review fixes: the order above puts remote answers before local tags, a local-only answer prints `ok?: ... (local, may be stale)`, never a plain ok. It compares git TAGS, not published releases, so a burned or draft tag can raise a WARN (advice to look). Not scheduled in CI: a scheduled nudge would belong to a shared job across cli and the BFF (triage api-13), not to this repo alone. Today it reports v0.154.0 vs newest v0.158.3. Re-vendoring was NOT done: it changes the command tree and must match the BFF pin, so it is a separate owner decision.

**Step-up cannot enrol (cli-7), RCA.**
- Symptom: an administrator with no second factor, on a gated call, was asked for a TOTP code they could not have, then got a failed verify.
- Root cause: `stepUpCall` treated every 412 carrying `mfa_challenge_token` as a TOTP challenge. For `mfa_registration_required` the BFF relays the issuer's ENROLL-scoped token (issuer v0.150.0), which cannot answer `/auth/mfa/verify`.
- Why it wasn't caught: the CLI tests only used a `step_up_required` 412; the enroll shape was never exercised.
- Fix: `noSecondFactor` (step_up.go) checks `errorCode(raw) == "mfa_registration_required"` before the token test, prints the body and an "enrol in the console, then retry" line, exits 1, sends no verify and no retry. Used by `stepUpCall` AND `pinTenantStepUp` (`config set tenant`, the sibling path with the same bug), and it covers a body with no token. Tests: `TestStepUp_412MfaRegistrationRequiredIsNotATotpChallenge`, `...WithoutTokenStillSaysEnrol`, `TestConfigSetTenant_MfaRegistrationRequiredIsNotATotpChallenge`. README and CHANGELOG Unreleased updated.
- Prevention: those tests pin the enroll shape on both paths. In-CLI TOTP enrolment is a feature, not built here; tracked in `BACKLOG.md`.

## 2026-12-11 — Release is a DRAFT until its pin is on main (RCA)

Release ordering: the release is DRAFT until its pin is on `main`.

**Symptom.** `release.yml` pushed the pin commit (`setup/pins/<version>.sha256`) to `main` in the `pin` job, AFTER goreleaser had already published the release. A failed push left a public release (and `latest` pointing at it) with no pin: `setup/` refuses a version with no pin and the installer refuses it too. Nothing retried or alerted.

**Root cause.** Publication and the pin were not ordered by intent: goreleaser published (`release.draft: false`) and the pin was a downstream job whose failure could not un-publish anything. The pin is `setup/pins/<ver>.sha256`, written by `setup/pin.sh` from the build's own `dist/checksums.txt`; `setup/verify.sh` (run by `setup/action.yml`) refuses a tarball whose sha256 is not in it.

**Why it wasn't caught.** No test pinned the job ordering, and the push has always succeeded in practice (main rarely moves during a release), so the failure path never ran.

**Fix.** `.goreleaser.yaml` creates the release as a draft. `pin` pushes with a bounded retry (max 3: on a non-fast-forward, fetch, rebase the pin commit, retry); a final failure is an `::error::` saying the release stays a DRAFT. A new `publish` job (`needs: [pin]`, default `success()`) runs `gh release edit "$TAG" --draft=false`, done by the pipeline, never by hand. `latest` resolves to published releases only, so a draft never becomes `latest`; the installer (served from the website repo, not here) was neither changed nor read.

**Prevention.** `scripts/test_release_workflow.py` (in `make self-test`) asserts draft, pin-push-before-publish, publish gated on `pin` success without `always()`/`failure()`, bounded retry, and the publish job's `contents: write`. A failed run leaves an unpublished draft: fix the push and re-run; do not publish by hand.

## 2026-12-10 — Adopt reusable-workflows v6.9.0 (F-052..F-055): re-vendor preflight, enforce the caches check

Why: owner ruling 2026-12-10, adopt RW v6.9.0 (F-052..F-055).
What: cli calls no RW workflow, so no pin moved. Preflight re-vendored (0 drift). The caches check runs in make workflow-parity and is enforced with no waivers (10 jobs, 0 findings).
Stayed pinned: nothing to pin.

## 2026-12-06 — Setup action drops the unused provider input; README verb coverage is tested

**Setup action `provider` input dropped, not given a flag.** `auth workload` takes only `--audience`; the OIDC token always comes from the runner's own GitHub endpoint, so `provider` fed nothing and `INPUT_PROVIDER` was set and never read. With the input gone, GitHub warns about an unexpected input instead of ignoring it silently. No caller in this repo or the umbrella workflows passes it. No `--provider` flag was invented.

**README lists every hand-written verb the usage text lists, plus `tenants set-owner|delete` and `user-api-keys update`.** `docs_verbs_test.go` derives the hand-written list from `usage()` and checks the generated ones against `buildCommands()`, so a new usage line without a README mention fails `go test`. The generated tree as a whole is deliberately not enumerated in README (it is discoverable with `realm-id <resource>`). `cmd/realm-id/error-reference.md` is vendored from the sdk repo (hash-gated by `explain_contract_test.go`), holds error codes and no CLI verbs, and was left alone. `isPersonOnlyVerb` no longer exists: person-only routing is `personOnlyRoutes` in `step_up_routes.go`.

## 2026-12-03 — Issuer v0.154.0 re-vendor exposes the ADR-126 passkey admin commands

**Why re-vendor now.** The BFF moved to issuer `v0.154.0` for api v0.54.1 (api `DECISIONS.md`, same date), and `scripts/issuer-pin-parity.py` requires the CLI and the BFF to pin the same issuer release, because every CLI command in session mode goes through the BFF's `/api/*` passthrough.

**Owner ruling 2026-12-03: expose all of it.** The re-vendor added two new resource groups and three unclassified segments, and the review gates (`TestTopLevelResourceGroupsAreReviewed`, `TestEverySpecSegmentIsClassified`) went red. The resulting commands are `passkeys revoke`, `related-origins list|update|check`, `authenticator-models list` and `rp-id-candidates list`. `check` is an action verb because it probes the origins and changes nothing. The two listing routes have no item route, so they go in `listOnlyCollections`. The ceremony routes under `/auth/passkeys/` stay out through skipPath's `/auth/` rule, because they need a browser. Committed to main without a release, the same as the v0.152.1 re-vendor.

## 2026-11-25 — Ruling 64: federation-binding create/revoke split out of the BFF step-up list; person-only locally

**Ruling 64 (root `DECISIONS.md` 2026-11-25, with 64a-64d; plan `plans/2026-11-25-ruling-64-fedbind-person-totp.md`).** The issuer now requires a signed-in person with a fresh TOTP, for that one operation, to create or revoke a federation binding. The BFF drops its own step-up rows for the two routes (api `DECISIONS.md`, same date) and relays the issuer's `412`.

**Decision for the CLI.** `POST /platforms/{id}/federation-bindings` and `DELETE /platforms/{id}/federation-bindings/{bid}` leave the BFF-parity list in `step_up_routes.go` and move to a CLI-local "person only" list. Why: `TestStepUpRoutesMatchTheBFFList` compares the CLI copy with the BFF list, which no longer holds these two; but a key or workload session can never complete them, so the CLI still refuses locally with exit 8 `needs_human`, nothing sent (the issuer would answer `403 not_available_to_api_keys`). A person's session is unchanged on the wire: the existing `stepUpCall` loop (412, `--totp` or prompt, `/auth/mfa/verify`, one retry) answers the issuer's challenge. `realm-id explain needs_human` names the two operations. The parity test stays; new tests pin the person-only list and the issuer-challenge retry.

**What a person sees.** The same prompt as any step-up, but the code must be fresh for THIS command: a code typed at login, or one already used for another create or revoke, does not count (one code per command; two commands within one 30 s step need the next code). A person with no authenticator gets `412 mfa_registration_required` and must enrol one before retrying (whether that 412 carries an enrolment token is open owner question Q4; this entry is neutral). A `409 binding_exists` or `409 last_machine_credential` returns the approval unspent, so an identical request within the approval's remaining 120 s needs no new code. Status: built 2026-11-25 (cli 666c2eb), not yet released (target issuer `v0.153.0`); the CLI adopts the verify body's `session_token` for the retry (README), which the issuer's token rotation requires.

## 2026-11-23 — auth workload keeps a person session and defaults the audience; step-up routes apply to every verb

Two rules now in force, both in the release commit.

`realm-id auth workload` never replaces a person's saved session: when the config already holds an `auth login` session (session token set, no session class) it exits 2 before any request, and the setup action points `REALM_ID_CONFIG` at `$RUNNER_TEMP/realm-id/config.json` (a caller-set value is honoured) so a job's session lives in a job-scoped file. It requests its OIDC token with the BFF URL as audience by default (`--audience` wins); the default follows the effective BFF URL, so an override of `REALM_ID_BFF` gets a matching audience, and in production it is the same value. Why: a workload run on a developer machine or a persistent runner must not destroy the person's login, and the BFF only accepts a token minted for it. Tests: `workload_session_test.go`, `TestAuthWorkloadAudienceDefaultsToTheBFF` and the flag-wins case. Supersedes the 2026-10-29 choice to store a workload session as the current session.

Every generated verb and `realm-id api` apply the step-up policy from a copy of the BFF's step-up routes (`step_up_routes.go`): a call matching a step-up route is refused with exit 8 `needs_human`, nothing sent, in a key or workload session. Why: a call a non-person session can never complete should fail locally and say so rather than reach the BFF. Tests: `step_up_policy_test.go`, `step_up_routes_test.go`.

## 2026-11-19 — doctor mints through /auth/token; saveConfig always tightens the mode

`realm-id doctor` checks the API key through `POST /auth/token` with `grant_type=platform_api_key`. `saveConfig` leaves config.json at mode 0600 whether or not the file already existed.

## 2026-11-19 — CLI builds the five ADR-119 § 6 verbs; the partner rotation template runs a line the CLI accepts

- `realm-id platform-keys revoke --realm <id> --keyId <id>` revokes a platform key; `realm-id platform-keys create --out <path>` writes the new key to a mode-0600 file (it refuses an existing path) and prints the key object without its `value`; the key is `.value` in the file.
- `realm-id tenants set-owner`, `realm-id tenants delete` and `realm-id user-api-keys update` exist; each needs a person's session and answers the MFA step-up with `--totp`.
- The setup action signs in with `realm-id auth workload --audience <audience>`, and the rotation template uses `--realm`, `--keyId` and reads the key from `.value`.

## 2026-11-19 — federation-bindings revoke allowed through the delete filter

Owner ruling: `realm-id federation-bindings revoke` passes the ADR-062 §5 delete filter, on the same reasoning that admitted key revokes (ADR-085 §8). It is a soft delete (`status=revoked`, the row stays readable) and a replacement is one `create` away.

Why it is needed: replacing a name-only binding with an id-pinned one must end by revoking the old one, because a token matching both bindings is refused as ambiguous (401). Without the verb that step cannot be done from the CLI.

Rule: `isRevocable` allows `DELETE /platforms/{id}/federation-bindings/{bid}`; every other DELETE stays filtered. `spec_test.go` pins the new verb and keeps the exact-allowlist check for all other DELETEs. Invocation: `realm-id federation-bindings revoke --platform <id> --bid <binding id>`.

## 2026-11-03 — workflow-parity PIN_DRIFT: split the Go 1.23 minimum leg into its own job (RCA)

- **Symptom:** `make workflow-parity` (and so `make check`) failed: `PIN_DRIFT tests.yml: go-version (matrix.go) is 1.23, config pins 1.27.2`. It had been a WARN until 2026-11-03.
- **Root cause:** the `adopted: 2026-10-20` grace window in `.workflow-preflight.json` expired, turning a latent WARN into a FAIL. `tests.yml:test` ran a two-leg matrix (Go 1.23 = go.mod minimum, 1.27.2 = fleet); the checker's `toolchain_overrides` apply to a whole JOB, so a matrix leg cannot carry one.
- **Why it wasn't caught:** during grace the finding was only a WARN, and nothing reminded us of the expiry date.
- **Fix:** `tests.yml` split into `test` (Go 1.27.2 only) and `test-min` ("Unit on Go 1.23 (go.mod minimum)", identical steps). `.workflow-preflight.json` gets a `toolchain_overrides` entry and an `ci-only` waiver for `tests.yml:test-min` (the laptop runs 1.27.2, so the minimum leg cannot run in the pre-push gate). The minimum-version proof is kept, not dropped. The `test` job's check name changes from `Unit (go test ./...) on Go 1.27.2` (matrix-derived) to the same literal text, and the 1.23 check is renamed to `Unit on Go 1.23 (go.mod minimum)`; `release.yml` consumes the whole called workflow, so it is unaffected.
- **Prevention:** when a config carries a grace date, treat the expiry as a dated TODO. Filed for devops (not done here): the canonical checker could support per-matrix-leg toolchain overrides, which would let a minimum-version leg stay a matrix leg.

## 2026-11-03 — Re-vendor issuer v0.147.0 / spec 0.66.0 to match api v0.47.0 (device-login release)

Re-vendored the embedded issuer spec from tag `v0.147.0` (info.version 0.66.0, was v0.144.0) with `scripts/revendor-spec.sh`, so the CLI matches the BFF (`api` v0.47.0) pinned for the device-login release; `scripts/issuer-pin-parity.py` was failing on api=v0.147.0 vs cli=v0.144.0.

What changed in the vendored spec: the four `/auth/device-authorizations` routes (start, `inspect`, `approve`, `deny`; ADR-122) were added and the `/auth/token` request body is now a `oneOf`. No other paths changed. `go test -race ./...` passes with no golden change. **Correction (2026-11-03, release prep for v0.6.2):** an earlier wording said these routes "appear in the generated tree"; they do NOT. A build of `bc603b3` answers `unknown command "device-authorizations"` and lists no new resource, so they are reachable only via `realm-id schema` and `realm-id api`, and v0.6.2 has no new typed command.

Not done here: the CLI's own device-login flow; this is the pin only. `make check` still fails `workflow parity` (tests.yml go 1.23 vs config 1.27.2), which predates this change and is filed in TODO.md.

## 2026-11-02 — Dealer splits mod λ (SPEC §14.14); the CLI keeps its own dealer, held to vendored shared vectors

**Problem.** `dealKey` split `d = d_ri + d_partner` modulo φ on the unreduced `key.D`, while SPEC §14.14 makes λ(n) canonical (`d` reduced mod λ, `d_ri` uniform in `[1, λ)`, redraw on a zero half). Signing was unaffected (λ divides φ), so this was conformance, not a live fault; but the CLI was the one dealer not held to the shared vectors, which is how it drifted unnoticed. The TODO item written earlier the same day said to move the CLI onto an sdk/go dealer (SPEC "owner ruling 9").

**Decision (owner, 2026-11-02).** The CLI **keeps its own dealer** and does not depend on sdk/go. The CLI is a console-tier client (the terminal twin of the RI UI), not a partner backend; a console tool pinned to the partner server SDK would ride that SDK's release train and force an sdk/go export only we need. Drift is held by a shared TEST: `cmd/realm-id/dealer_test.go` runs the four `SPEC14_14_dealer` checks (vector split with `d_ri > d`, range over 20 deals, round trip, zero half refused; shape is in `signing_keys_v3_test.go`, which now also asserts the partner share carries no `d_ri` or `d`).

**How the vectors arrive.** CI here cannot read `sdk/`, so the whole `vectors.json` is vendored to `cmd/realm-id/testdata/split-vectors.json`, pinned in `cmd/realm-id/SPLIT_VECTORS_CONTRACT` (sdk commit + sha256), written by `scripts/revendor-split-vectors.sh <sdk sha>` and re-hashed by `TestSplitVectorsMatchTheirPin`: the same pattern as `error-reference.md` (2026-10-14).

**Implementation.** `dealKey` = `rsa.GenerateKey` + `dealFrom`; `lambdaOf` and the pure `splitWithDRI` carry sdk/go `rotation.go`'s names and maths so the two diff cleanly. `dealt` gains `p, q` for the range test; they are never serialised. stdlib only. Existing partner shares stay valid (any split that sums to `d` mod λ signs); only new deals change; no wire or bundle-format change.

**Supersedes** the E6 entry's (2026-10-29) "revisit when the sdk publishes a stable crypto module": the CLI's crypto stays its own by design, not for lack of a module.

**Verified.** Mutation: `lambdaOf` returning φ fails the vector, range and zero-half tests; one changed byte in the vendored file fails the pin test.

## 2026-11-01 — Hide split-signing and installation pass routes from the generated tree (re-vendor v0.144.0)

Re-vendored the issuer spec at issuer v0.144.0 (spec 0.65.0) so the CLI pin matches the api repo. The new split-signing routes (`/platforms/{id}/signing-keys/split` and every sub-path) are hidden from the GENERATED tree because the hand-written `realm-id signing-keys` owns that surface and two verbs for one surface would disagree. `/integrations/installations/{install_id}/pass` is hidden too: it has had no CLI exposure review, and `realm-id api` still reaches it. Both rules live in `skipHandWritten`, called from `skipPath` so the segment-classification guard never sees them. `/auth/token/partial` needed no rule (the `/auth/` skip already covers it). Generated command set is unchanged: 115 entries, 0 added, 0 removed, 0 changed. actionVerb and listOnlyCollections were deliberately not touched.

## 2026-10-30 — R41 CLI: config set tenant answers MFA; stepUpCall adopts the verified session (RCA)

**R41 CLI: `config set tenant` answers the MFA challenge; `stepUpCall` adopts the verified session.**
`config set tenant <id> [--totp CODE]` now handles a 412 from `/switch-tenant`: it reuses the step-up prompt (`verifyStepUp`: flag, else hidden prompt on a terminal, else exit 3), POSTs `/auth/mfa/verify`, adopts the body's `session_token` into config and saves the tenant only after the verify succeeded. A wrong code changes nothing. `selectTenantAfterLogin` wording is unchanged and there is no numbered pick (ADR-062). Owner ruling 2026-10-30 (R41 rulings 6 and 7).

RCA (latent bug found by the red test `TestStepUpCall_RetryUsesAdoptedToken`):
- **Symptom:** after a successful step-up verify, the retried mutation (`user-api-keys create`, `signing-keys ...`) answered 401 `session_expired` for a human `auth login` session. Not seen in the field; the 412 path had no test against a server that deletes the old session.
- **Root cause:** `stepUpCall` discarded the `/auth/mfa/verify` body and retried through `bffCall` with `cfg.SessionToken`. The BFF's `finishMFARecord` mints a NEW session on verify and deletes the prior `rsid_` bearer, so the retry carried a deleted token.
- **Why it wasn't caught:** the step-up fakes answered verify with a bare 200 and left the old token valid, so the fake was more forgiving than the real BFF.
- **Fix:** `verifyStepUp` decodes the verify body and adopts `session_token` (saved to config; a `REALM_ID_API_KEY` key session only updates the in-memory cache, never config); `stepUpCall` and `pinTenantStepUp` both use it.
- **Prevention:** `r41BFF` in `cmd/realm-id/r41_picker_test.go` deletes the old session on verify like the real BFF; reuse it for any new step-up verb.

## 2026-10-29 — E6: split-signing CLI built — BFF-only sessions, own crypto, exit 6/8/9

The planned split-signing CLI (v3 plan § 3.9, § 7.2, W6 row E6) is built. Decisions a later session
must not re-litigate:

- **The CLI carries its own split crypto on the standard library**, not `sdk/go` via a `replace`.
  A local `replace ../sdk/go` breaks any build that does not have the sdk repo beside it (CI,
  goreleaser, the Docker context), and the CLI needs only the envelope v1, the dealer split and
  the cosignature completion (about 150 lines). The E2 tests verify with an independent
  implementation, which is the drift guard; revisit when the sdk publishes a stable crypto module.
- **Credentials are BFF-only.** `uk_live_` becomes a key session at `POST /auth/key-session`
  `{api_key, tenant_id?}`; a CI runner's OIDC token becomes a workload session at `POST
  /auth/workload-session` `{subject_token}` (dispatcher's wire; the BFF implements the same). The
  workload class and actor role are stored in the config file, a key session never is.
- **`needs_human` is decided from local state before any request**, so a refused verb sends nothing,
  not even the key exchange. R72 is the only exception (`platform-keys create` for a
  `platform_mgmt_api` workload actor).
- **Exit 6 vs 7** follows the status (401 vs 403) for every verb; exit 9 only for the split-signing
  codes (`handshake_failed`, `share_load_failed`, a share or cosignature the CLI cannot complete).
- **E2's flag and format choices stand** (recorded as reversible dispatcher calls): KEK in
  `REALM_ID_SHARE_KEK` as base64url without padding, 32 bytes; `bundle.json` + `public.json`.
- **`gsm:` and `redis:` share targets are refused with exit 2** (SDK add-ons; a redis client would
  be the CLI's first dependency of that kind). `file:` and `stdout` only.
- **`user-api-keys create` resolves `{uid}` from `GET /me` `user_id`, falling back to the literal
  `me`** when `--user` is absent. Unverified: whether the issuer accepts `me` for `{uid}`.
- **`needs_human` and `split_upload_not_allowed` are answered by a CLI-local `explain` table**
  because the vendored error reference is hash-gated and re-vendored only at a tag; neither is in
  the sdk's reference yet.
- Old tests that encoded removed behaviour were changed in the same change: `TestExitForStatus`
  and `TestWhoami_DeadSession…` (401 is 6), and the two `TestResolveCredential_ServiceMode*` tests
  (now the BFF key exchange).

## 2026-10-27 — W0b: planned CLI docs follow R60-R76 (human-only verbs, exit 6/7 for G19)

W0b D9 doc pass on the planned split-signing section of README.md, per rulings R60-R76.

- BFF-only (R6, R63) now names partner CI key rotation via api.realmid.dev. Reach is the holder's
  reach, exactly today's console reach (R68.1, R74); never-via-key applies (R55).
- Verb rules: signing-keys upload|extend|cancel|downgrade|rotate|recover are human-only (R73);
  platform-keys create|revoke for a person or a carried platform_mgmt_api workload session only
  (R72); every other key/workload session gets needs_human, exit 8.
- Exit mapping (G19): platform_bearer_required (401) exits 6, actor_required (403) exits 7.
- The CI service-account rotation path is dropped (R73); R56 is superseded by R64/R65.
- release-B qualifier on login_grant_removed removed (R62, one release).
- cmd/realm-id/error-reference.md is NOT edited: it is a hash-gated vendored copy of the sdk's
  docs/error-reference.md (ERROR_REFERENCE_CONTRACT, revendor-error-reference.sh). Its "release A"
  wording and missing G19 rows must be fixed in the sdk file, then re-vendored at an sdk commit sha.

## 2026-10-27 — Planned key-session docs follow R55-R58

README's planned section scoped to R57 and R58. The CLI refuses `rk_live_` locally on the user-key path only, and `realm-id doctor` keeps working until service mode is removed. A key session gets no refresh token. Per R55 every key session is refused on the never-via-key list, and per R56 SA management is a "no API key" operation, so a platform token may still do it. Docs only.

## 2026-10-27 — Split signing and BFF-only CLI: planned docs first, vendored error reference untouched

The CLI is moving to BFF-only with split signing (rulings R6, R7, R24, R40, R41, R47; gap
defaults G13, G14, G15; plan `plans/2026-10-27-split-signing-v2.md` § 5.1 in the root repo).
Nothing is built yet; this entry records the documentation decisions made first.

- README.md gains a "Planned" section (marked NOT BUILT YET) with the `signing-keys` family
  (G14: init, upload, status, extend, cancel, pin, rotate, recover, downgrade), the `--share-to`
  targets including `redis:<url>` keyed by `REALM_ID_SHARE_KEK` (G13), the exit codes 6-9 and the
  G15 error-code names (the W0-proposed names are starred; the owner may rename them).
- The service-mode text in today's README (`rk_live_` in `REALM_ID_API_KEY`, issuer-direct typed
  tree, the provisioning-run advice, the `doctor` key check) is tagged "removed by R6/R7" but kept,
  because it still describes the shipped binary. Delete it when the code is removed.
- "Run `init` yourself, not via an agent" (J5) is stated in the README: the private key and the
  kept share must not pass through an agent's context.
- `cmd/realm-id/error-reference.md` is NOT edited. It is vendored byte-for-byte from the sdk's
  `docs/error-reference.md`, embedded in the binary, and pinned by `ERROR_REFERENCE_CONTRACT`
  (sha256, checked by `TestErrorReferenceMatchesItsPin`); a hand edit fails the build. It has no
  hand-written parts. The new codes reach `explain` by landing in the sdk error reference and
  running `scripts/revendor-error-reference.sh <sdk sha>`.
- Exit 401 moving from 7 to 6 will be a `### Breaking` CHANGELOG item when the code ships.

## 2026-10-21 — goreleaser's Go 1.23 is a declared per-job override, not drift

**Decision.** `.workflow-preflight.json` gains `toolchain_overrides["release.yml:goreleaser"] =
{"go": "1.23"}`, and the `tests.yml` matrix's fleet leg moves from `'1.27'` to `'1.27.2'`.

- workflow-preflight re-vendored at the canonical version that has the owner's two 2026-10-21
  rulings. A per-job override needs a reason. A repo-wide allow-list was rejected.
- The release job deliberately builds at the `go.mod` minimum (see "Why `1.23`" above). Before
  this, parity reported it as `PIN_DRIFT`, which would have started blocking on 2026-11-03. With
  the override removed, it still reports exactly that one job, so the override is load-bearing.
- `'1.27'` → `'1.27.2'`: the owner ruled that exact patch versions are intended, because a
  patch-level CI/laptop mismatch caused an earlier failure. The checker cannot see a matrix
  value, so this was a hand fix.

## 2026-10-20 — Fleet par: todo-hygiene and workflow-preflight vendored; actionlint installed from a checksummed tarball

Fleet par pass (2026-10-20, devops brief). Vendored the fleet `todo-hygiene` and `workflow-preflight`
checkers with `.todo-hygiene.json` and `.workflow-preflight.json`, and wired both into `make check`
(so the pre-push hook) and the existing `workflow-hygiene.yml` jobs (no new workflow).

Why: CI had checks the laptop gate skipped, and `workflow-hygiene.yml` linted through
`raven-actions/actionlint`, which cannot be proven to be the actionlint the laptop runs (parity
reports it as DIVERGED). It now installs actionlint 1.7.12 from its release tarball (SHA-256
checked) and runs `make workflow-lint`, the same target `make check` runs; the preflight `lint`
carries its own shellcheck canary, so the hand-written canary step was dropped. `make
workflow-parity` runs in the `pinned` job under setup-go 1.27.2 because parity compares the pinned
toolchain with `go env GOVERSION`.

Not applicable here, with the reason: docker-hygiene (no Dockerfile or compose file),
claude-md-hygiene (no CLAUDE.md; README is the cold-start doc), api-contract-check (a JS/Babel
checker for api-client source; this repo is Go and generates its command tree from the vendored
issuer spec), doc-nav (vendored only into a repo whose CI runs it; this CI does not). Reusable
workflows: none called, so the tag-pin check is vacuously met.

Open: `release.yml` builds with Go 1.23 on purpose (go.mod minimum, what goreleaser ships) while
the config pins the fleet Go 1.27.2, so parity prints PIN_DRIFT as a warning that becomes a
failure on 2026-11-03. Needs an owner call; not guessed here.

## 2026-10-19 — proof and invitation resend exposed in the CLI (owner ruling)

The cli exposes the holder's phone proof (`POST /me/contacts/{contact_id}/proof` and `/proof/confirm`) and invitation resend (`POST /tenants/{id}/invitations/{inviteId}/resend`) as typed commands (owner, 2026-10-19). ADR-062 section 5 keeps irreversible acts out of a machine-driven binary, and neither is one: proof sends a code to the caller's own contact and confirm proves it, and resend re-sends an existing invitation. They had been held out by two `skipPath` cases (added with the v0.139.0 re-vendor, pending this ruling); those are removed and `proof` and `resend` join `actionVerb`. Shapes: `realm-id contacts proof --contact_id ID --field delivery_mode=sms`, `realm-id proof confirm --contact_id ID --field code=...`, `realm-id invitations resend --tenant T --inviteId ID`. The confirm step derives on its nearest static parent, so it lands in a new reviewed group `proof` rather than `contacts confirm`; `TestTopLevelResourceGroupsAreReviewed` lists it with this ruling.

## 2026-10-17 — 2026-10-17 — messaging exposed in the CLI; secrets by stdin or hidden prompt, never a flag

The `messaging` group (ADR-115, in the embedded `v0.138.0` spec) was hidden by an early return in
`skipBFFOnly` while the owner decided how the CLI takes its write-only provider secrets. Ruling
2026-10-17: build it, and the secret is read from stdin or a no-echo prompt, never a flag.

- **Exposed** as `messaging describe|update|revoke --channel sms|whatsapp` (the generator
  derives the group from the nearest static segment, and `{channel}` becomes a required
  `--channel`). `isRevocable` now admits `/platforms/*/messaging/*`: a revoke is undone by a PUT,
  and without it a partner cannot remove a leaked provider secret from the CLI.
- **Secret rule lives in `buildBody`** for `PUT .../messaging/...` only (`messaging.go`): the three
  secret keys are refused via `--field` (incl. `k:=`) and `--json`, with an error naming the key and
  stdin, never the value. Accepted: JSON on stdin; `--secret-stdin` (one line -> `auth_token` for
  sms, `access_token` for whatsapp); a hidden prompt when stdin is a TTY and the body carries no
  secret. The prompt reader is the package var `secretPrompt` (nil in prod).
- **`--secret-stdin` fills one field per channel.** The sms `api_key_sid` + `api_key_secret` pair
  is sent as JSON on stdin; adding a second flag for it was not asked for.
- **`--secret-stdin` elsewhere is an error**, not ignored: a flag that silently does nothing would
  let an operator believe a secret went somewhere.
- **Dependency:** `golang.org/x/term v0.27.0` (+ `x/sys v0.28.0`). Chosen as the newest term whose
  `go` line is 1.23, because CI and goreleaser deliberately build with Go 1.23; a newer term would
  have forced the `go` directive up.
- `explain` also answers the topic `messaging` (not an error code) with the guide.

## 2026-10-15 — Embedded issuer spec re-pinned to v0.136.0 (custom_claims and viewer removed); the command tree does not move

**What.** `cmd/realm-id/openapi.yaml` was re-vendored from issuer `v0.136.0` (spec `0.54.0`), the
same day as the `v0.135.2` re-pin below. `v0.136.0` is live, and it removed login `custom_claims`
(3 request shapes) and `viewer` from `outgoing_owner_role`. It was the first flagged, owner-approved
breaking spec change to ship in one release (root `DECISIONS.md` 2026-10-15).

**Why.** The pin must name the issuer prod runs, and the root `scripts/issuer-pin-parity.py` reports
both pins (api `ed3c1a5`, this one) agree on `v0.136.0`.

**The command tree does not move.** Both binaries were built, HEAD before and after. Every
resource's verbs and every verb's `--help` were dumped, the same method as the `v0.135.2` entry:
16 resources and 59 verbs, byte-identical. Neither removed field reaches a generated command. The
spec tests pass.

## 2026-10-15 — Embedded issuer spec re-pinned to v0.135.2 (v0.135.1 was burned); the command tree does not move

**What.** `cmd/realm-id/openapi.yaml` was re-vendored from issuer `v0.135.2` (spec `0.53.2`) with
`scripts/revendor-spec.sh`, replacing the pin to `v0.135.1`. That version was BURNED and never
deployed: its root release run stopped before any draft, because `spec-compat` refused its spec
removals. `v0.135.2` is the issuer prod runs. It lists login `custom_claims` (deprecated, ignored)
and `viewer` on `outgoing_owner_role` (refused) again; nothing else differs (19 spec lines).

**Why.** The pin must name a deployment that exists. The api pin moved to the same tag at
api `7ccd3dc`, and the root `scripts/issuer-pin-parity.py` reports "all 2 vendored issuer pins
agree on `v0.135.2`".

**The command tree does not move.** Both binaries were built (HEAD before and after), and every
resource's verb list plus every verb's `--help` was dumped. That is 16 resources and 59 verbs, and
the two dumps are byte-identical. This is expected, not a blind spot: neither changed field reaches
a generated command. Login is hand-written, and there is no owner-transfer verb. A first attempt
used `--json help`, which is not a command. It printed the same error from both binaries and so
"matched": a zero diff that proved nothing. `TestVendoredSpec`/contract tests pass.

## 2026-10-14 — explain: error codes answered from an embedded, commit-pinned sdk error reference

**Decision.** `realm-id explain <error_code>` answers from the SDK's `docs/error-reference.md`, EMBEDDED in the binary and pinned to an sdk commit (`ERROR_REFERENCE_CONTRACT`: sha + sha256), not fetched at run time and not read from the sibling working tree.

**Why.** An agent that hits `missing_tenant_id` should get the partner-facing "what to do" without a network call or a docs trip. Embedding makes it offline and deterministic; pinning to a commit (same idea as `revendor-spec.sh`, but a commit because the sdk has no tag for docs) means the answer names exactly which reference it came from (`source_sha`), and a hand-edit of either file fails `TestErrorReferenceMatchesItsPin`.

**Parser traps handled.** Two header shapes (`When` / `Meaning`); `|` inside backticks is not a cell break; a code can sit in several sections (all rows returned, each with its section); one cell can name two codes (`a` / `b`) and yields a row per code. `TestErrorReference_ParseIsSane` requires at least 200 rows, so a broken parse cannot pass.

**Exit codes.** 0 found, 1 `unknown_error_code` (with edit-distance/prefix suggestions), 2 usage — matching verify-token and plan-import.

**Cost.** The reference goes stale until someone re-vendors; the binary says which sdk commit it carries. No new dependencies.

## 2026-10-14 — helper commands: doctor exit 3 for incomplete, common JSON envelope, critic fixes

**Critic fixes to verify-token, doctor and plan-import, and two rulings (dispatcher, 2026-10-14).**

R1 — doctor exit codes: 0 = every check PASS, 1 = any FAIL, 3 = no FAIL but at least one SKIP ("incomplete"). A run that skipped checks is not an all-clear; before this, a doctor with no key and no realm exited 0 having checked only health. 3 is free in the ADR-062 §1 table (4 conflict, 5 not found, 7 forbidden). Documented in the README and in the usage text.

R2 — one JSON envelope for every helper command: `{"command", "ok", "errors":[{"code","message"}], ...command fields}`, one shared type in `helpers.go`. verify-token's `valid` became `ok`; doctor gained `ok`; plan-import's `errors` mirrors its error-severity problems; every failure carries a structured snake_case `code` (via a `codedError`), never a code embedded in free text.

Fixes: (1) the "never fetch from the token's own iss" test now points `iss` at a SECOND server that serves the signing key and asserts it gets zero hits, with the specific codes `wrong_issuer` / `wrong_algorithm`; mutation-checked (a verifier that follows `iss` goes red: ok=true and one hit on the foreign host). (2) verify-token refuses non-access tokens with `not_an_access_token`: a `typ` outside {JWT, at+jwt, application/at+jwt} (absent refused) or an `events` claim, mirroring the issuer's `AccessOnly`; plus the issuer's internal challenge tokens (sub `authsvc`, scope `auth:*`), which AccessOnly does NOT catch (same key, typ JWT), so that part is the CLI's own rule, read from `authsvc/service.go` mintBaseJWT. The output also lists `not_checked`: `aud` unless `--aud` is given, and `revocation` always, since the CLI cannot see session state. (3) doctor with `--realm` requires the minted token's `iss` to name that realm (`realm_mismatch`), so a key for realm A cannot pass a run configured for realm B. (4) doctor's key checks use the injected client, not the global one (test counts requests through a transport). (5) Claim wording: `domain` is set by the issuer (ADR-064); `role` is the lookup key on the direct-bearer path while the permissions come from the database; `jti` is a fresh per-token id, distinct from `sid` (ADR-109 D3), and the test fixture now models that.

## 2026-10-14 — doctor: key proven by exchange + verify; health asserts the body; realm is explicit

**`doctor` proves an API key by the exchange plus a signature check, not by a GET, and needs the realm id passed in.** The brief asked for the cheapest real read; the spec has no read open to every platform key regardless of its permissions, and a 403 from a permission-gated read would be reported as a bad key. The `platform_api_key` login exchange is the issuer's own accept/refuse decision (and what the typed tree already does), and verifying the token it mints against the JWKS shows the key leads to something a partner's verifier will accept. Health asserts the `/.well-known/health` BODY (`status == UP`): it answers 200 while degraded, and `/.well-known/alive` proves nothing about the datastore (the 27-hour 2026-09-21 outage). The realm id is never guessed from the configured platform: `--realm`/`$REALM_ID_REALM` or the discovery and JWKS checks SKIP with the reason. A SKIP is not a PASS, and the report states `ran N of 5`.

## 2026-10-14 — plan-import: offline bulk-import validation derived from the handler

**`plan-import` follows the handler, not the spec text, and says what it cannot know.** The CSV columns are the `ImportUserRow` fields of `POST /tenants/{id}/users/import` (ADR-073 Release B). Where the spec and `issuer/internal/httpapi/user_import.go` disagree, the handler decides: the spec describes `phone` as "E.164 (leading '+')" but the handler enforces strict E.164 (`contact.IsE164`, ADR-103 D5), so `+1 (555) 010-9999` is an error here; the handler's email check is only "contains '@'", so anything stricter is a WARNING (the issuer would accept it), never an error. Row numbers are the issuer's own `line` (1-based data row, header excluded) so a problem here matches the issuer's phase-1 report, with `file_line` beside it for the editor. Role existence, seating authority, collisions with existing data and `single_tenant_membership` are NOT checkable offline and the output lists them as not checked, rather than implying a clean plan means the import will commit. The command never makes a network call (test points the BFF/issuer env at a server and asserts zero hits). Not run through the generated tree: it writes nothing, so `skipDestructive()` has nothing to filter.

## 2026-10-14 — verify-token: configured issuer picks the JWKS host, never the token

**Why a hand-written command, and why `iss` does not choose the key host.** `verify-token` is one of the helper commands dispatched by name ahead of the generated tree (ADR-062 §1 still governs the tree; these four do not write, so `skipDestructive()` is irrelevant to them). Facts were read from the issuer, not assumed: RS256 is the only signing algorithm (`internal/signer`), `iss` is `<issuer base>/<realm id>` and the JWKS lives at `/{realm}/.well-known/jwks.json` (swagger tag JWKS). The token is untrusted input, so deriving the key URL from its `iss` alone would let a forged token vouch for itself against its own host; the base is therefore the configured issuer and a foreign `iss` is refused before any request (test asserts zero JWKS hits). No clock leeway is applied: the tool reports the precise boundary rather than hiding skew.

## 2026-10-13 — Embedded issuer spec re-pinned to v0.134.0; users password-reset is a typed command

**What happened.** Re-vendoring the embedded issuer spec to `v0.134.0` (spec `0.53.0`, kept in
step with the BFF; `scripts/issuer-pin-parity.py`) turned `TestEverySpecSegmentIsClassified` red:
the new `POST /tenants/{tid}/users/{uid}/password-reset` (ADR-111, admin "send a reset link") ends
in a segment `actionVerb` does not name.

**Ruling (owner, 2026-10-13, asked in plain words, answered "Yes, add the command").** It becomes
the typed command `users password-reset`. Exposing a verb is a review decision here, and this one
is safe: it is non-destructive (it emails the member a single-use link), the caller needs
`users:manage`, and it matches the console. `skipDestructive` is unchanged.

**What stays out.** The anonymous token routes `POST /auth/password/reset` and
`/auth/password/reset/inspect` take the emailed token, not an admin session. They never tripped
the classification test because `skipPath` drops every `/auth/` path before derivation;
`TestAnonymousPasswordResetRoutesAreNotTyped` now pins that.

**Change.** `actionVerb` gains `password-reset`; the derive test covers the new verb; the vendored
spec and `ISSUER_CONTRACT` move to `v0.134.0`.

## 2026-09-06 — the spec is vendored from a release tag, because a wrong vendor here is a wrong program

**Problem.** `cmd/realm-id/spec.go` re-synced the embedded issuer contract with

```go
//go:generate cp ../../../issuer/docs/swagger.yaml openapi.yaml
```

a copy from the sibling **working tree**. Whatever bytes happened to be on disk
became this binary's command surface. Three ways that goes wrong and nothing
notices: the issuer checkout is on a feature branch or mid-edit (we ship
commands for endpoints that exist nowhere), it is simply behind (we silently
delete verbs), or — the only safe failure — the path is absent and `cp` errors.

This matters more here than in any other repo that vendors this file. This CLI
has **no SDK dependency**: `buildCommands()` derives every group, verb, flag and
argument from the embedded spec at startup (ADR-062 §1). A wrong vendor does not
produce a wrong document, it produces a wrong **program**. And the path is
exercised often — this log already tracked eight re-vendors before this entry.

**Found from the outside.** This was not noticed here. It surfaced while
building `Realm-ID/api`'s contract-parity gate, whose tag-only constraint made
the working-tree `cp` visible by contrast. Worth recording: the defect had
survived eight uses of the mechanism it lives in.

**Decision.** Vendor from a **release tag**, record the provenance, and prove it
in a test.

- `scripts/revendor-spec.sh <vX.Y.Z>` refuses anything that is not `vX.Y.Z` and
  reads the *tagged blob* (`git show <tag>:docs/swagger.yaml`, or `gh api` at the
  same `?ref=`), so a dirty worktree cannot leak in by construction rather than
  by discipline.
- `cmd/realm-id/ISSUER_CONTRACT` records the tag, `info.version` and a `sha256`.
  The **tag** is the identity: `info.version` does not name a release (issuer
  `v0.121.0` and `v0.121.1` both serve `0.46.0`), and this log's own re-vendor
  entries are titled by `info.version`, which is why that ambiguity was easy to
  miss.
- `cmd/realm-id/spec_contract_test.go` makes the record load-bearing: the
  embedded bytes must hash to what `ISSUER_CONTRACT` says, the pin must look like
  a release tag, and — the non-vacuity half — a real command tree must still come
  out of it. The hash check alone would pass just as happily on a valid but
  gutted spec, and this binary's whole surface is derived from that file.

**`go:generate` was deliberately NOT repointed at the script.** A bare `go
generate ./...` must not re-vendor: choosing which issuer release this CLI
targets is a decision someone makes, not a step a build runs.

**The cross-repo half, and why it is not here.** In session mode — the default —
every generated command goes to `bffURL() + "/api"` (`resolveCredential`,
`commands.go`), i.e. through `Realm-ID/api`'s passthrough, which strips the
prefix and forwards the issuer path verbatim. The chain is *CLI → BFF `/api/*` →
issuer*, and the contract at both ends is the issuer's. So this CLI and that BFF
must be pinned to the **same** issuer release, or we offer commands the BFF's own
pinned contract does not describe. Neither repo can see the other — separate
repos, separate CI checkouts — so the check lives in the umbrella
(`Realm-ID/project`'s `scripts/issuer-pin-parity.py`, in its `make check`), which
is the only place both are visible. That is the same split the owner's testing
model names: each repo owns its own tests, the umbrella owns what spans repos.

**Nothing changed in the binary.** The committed `openapi.yaml` already hashed
byte-identical to issuer `v0.121.1`, so the command tree is untouched (101
commands, 31 groups). The defect was **latent, not active** — which is exactly
why it needed fixing before it wasn't.

**Tradeoff.** `scripts/revendor-spec.sh` is a near-copy of the one in
`Realm-ID/api`. Two separate repos with separate CI checkouts and separate
release trains cannot share a script, and the umbrella pin-parity check is what
stops the two copies drifting into disagreement about what is pinned. A shared
script would be tidier and unrunnable.

## 2026-09-05 (latest) — a local `make check` before `git push`, not just a CI verdict after it

> **Superseded 2026-12-15** by "Public repo: suites run in GitHub CI, the pre-push hook keeps the lint checks, a release tag needs a green run". The text below is history; the hook now runs `make prepush`, and `make check` is a stub.

**Problem.** This repo has a 100% CI success rate (0 failures / 28 runs) — the
one clean repo in the `Realm-ID/project` workspace. That is not because its
gates are weaker; it is because they are cheap and few (`gofmt`, `go build`,
`go vet`, `go test -race`, a changelog-order grep). A workspace-wide audit
(`CI-FAILURE-AUDIT-2026-09-05.md`, root) found 61% of all failures across the
other six repos are exactly this class of check — fully determined by the
working tree, no network/secrets/Docker required — reaching CI only because no
repo had a local entry point that would have asked first. `.git/hooks/` was
empty and there was no `Makefile`, here same as everywhere else; the absence
just hadn't cost anything yet.

**Decision.** Add the same three deliverables every repo in the workspace is
getting this pass (`.scratch/preflight/SPEC.md`, workspace root, is the single
contract all of them implement):

- `Makefile` — `check` runs gofmt/build/vet/`go test -race`/changelog-order
  with the SAME command strings `tests.yml` and `changelog-hygiene.yml` use
  (measured cold: ~24.7s, well under the 60s budget); `release-check
  VERSION=x.y.z` runs `release.yml`'s changelog-tag-entry gate against the
  working tree, before any tag exists; `install-hooks` points
  `core.hooksPath` at the tracked `.githooks/`; `self-test` runs the new
  checker script's own tests.
- `.githooks/pre-push` — runs `make check`. Not version-controlled by git itself, hence the
  tracked directory + `core.hooksPath` indirection.
- `scripts/preflight-parity.sh` (+ `preflight-parity_test.sh`) — this repo's
  gofmt/build/vet/test/changelog commands are re-typed in the Makefile rather
  than called through a shared script, because in the YAML they are one-liners
  inline in `tests.yml`/`changelog-hygiene.yml`, not their own script. A second
  copy of a command string is exactly the class of drift this workspace has
  been burned by before (a private seed-list copy diverging from the real one,
  root memory `feedback_never_duplicate_a_seed_list`), so `preflight-parity.sh`
  asserts the two copies still match and runs first in `check`, ahead of the
  gates it protects. Its own test file runs before it in `self-test`/`check`
  per the checker-tests rule — a broken checker must fail as a broken checker,
  never manufacture a false finding, the fault `scripts/todo-ranking-hygiene.py`
  shipped with once already.

**Deliberately excluded.** No golangci-lint step: `tests.yml` runs no lint job
on this repo, so mirroring one would make the local gate diverge from CI in the
other direction (stricter than the tree it is meant to predict). No
`goreleaser` dry-run in `release-check`: `release.yml`'s `goreleaser` job needs
network + `GITHUB_TOKEN` and is not a working-tree-determined gate; the
existing `changelog: tag` script is the only assertion `release-check` runs,
per the SPEC's "reuse the hygiene script, don't reimplement the release."

**Why now, not earlier.** `tests.yml` itself is one day old (previous entry,
below) — there was nothing worth mirroring locally until it existed.

## 2026-09-05 (later) — the test suite gated nothing, and the release is now gated by the same workflow as a commit

**Problem.** This repo had four test files and no runner. `release.yml` ran
`changelog-hygiene.sh` and `goreleaser release`; nothing in `.github/` or
`.goreleaser.yaml` invoked `go test`. The suite had never gated anything, in
any repo state, since the CLI was created.

It stopped being theoretical the same day: the `queryParamLabel` regression
test (the entry below) exists precisely so a future refactor cannot silently
relabel a write-side flag as a read filter — and nothing would ever have run
it. A second-order cost is worse than the first: "run it the way CI runs it" is
correct guidance everywhere else in this workspace and was a NULL instruction
here, so following it produced a false green.

**Decision: one workflow, invoked from both places.** `tests.yml` runs gofmt,
`go build`, `go vet` and `go test -race` on push-to-main, pull_request and
workflow_dispatch — and also declares `workflow_call`, which `release.yml`'s
`goreleaser` job now depends on via `needs: [changelog, test]`.

*Why the release gate, and not just the branch gate.* `paths-ignore: '**.md'`
keeps the batched-release cost posture — a release bundle here is mostly
CHANGELOG/TODO commits and those stay free. In the issuer that same filter
opened a hole at release time: it tags a docs-only CHANGELOG commit, so the
TAGGED SHA got no run and `await_ci` had to guess a verdict, which promoted a
red tree (`v0.106.0`) and an unverified one (`v0.117.0`). The CLI has no
promote step to teach, so the gate is a dependency instead. Invoking the
workflow rather than copying its steps is the point: a release cannot come to
be gated by a weaker check than a routine commit is, because there is only one
check.

*Why `1.23` and not the issuer's `1.26`.* The gate must compile what goreleaser
ships. A newer toolchain in the test job would be testing a tree the release
never builds.

*Why `-race` and `gofmt` are in from day one.* Both were MEASURED clean before
being added — 0 races over the single package in 21.2s, `gofmt -l cmd` empty —
and that measurement is the whole argument for adding them at that moment. The
ratchet is one line while it is green and an open-ended debugging session once
it is not. `gofmt -l` also derives its file list from the tree, which matters:
elsewhere in this workspace the same drift was tracked as a hand-written list
of filenames, and every re-check found the NAMED files clean and DIFFERENT ones
drifted.

**Trap recorded.** `tests.yml`'s concurrency group carries a literal `tests-`
prefix. Under `workflow_call`, `github.workflow` resolves to the CALLER's name,
so the bare `${{ github.workflow }}-${{ github.ref }}` would evaluate at tag
time to exactly `release.yml`'s own group — which sets `cancel-in-progress:
false` deliberately, where this one sets `true`.

**Not done.** The pinned-SHA rewrite of `release.yml` and `changelog-hygiene.yml`
is in flight on `ci/workflow-hygiene` and is not duplicated here; this commit
touches only the `goreleaser` job's `needs:` line and adds a job above it, so
that branch should merge with at most a trivial conflict. `tests.yml` is itself
SHA-pinned and passes that branch's pin check as written.

## 2026-09-05 — every query flag is labelled "(filter)", including a safety-guard override

**Problem.** `role-templates update --help` rendered
`--override_seated <val> (filter)`. `override_seated` does not filter
anything — it overrides the ADR-101 §Amendment 2026-09-04 seat guard, forcing
through an edit the issuer would otherwise refuse with
`409 role_template_seated`. `printCommandHelp` annotated **every** query
parameter on **every** generated command as `(filter)` with no exceptions;
`scopes rename`'s `dry_run` had the identical problem (labelled a filter when
it actually skips the write).

**Decision: derive the label from the operation's HTTP method, not a list of
parameter names.** A GET can only ever narrow or page through what it
returns — nothing on a read path mutates state — so every query parameter on
a GET command stays honestly `(filter)`. A query parameter on any other verb
(POST/PATCH/PUT/DELETE) is attached to an operation whose point is to change
something, so it is steering what the write DOES, never narrowing a result
set; it gets a neutral `(option — changes what this call does, not what it
returns)` instead.

**Why not a hand-maintained list of "dangerous" parameter names** — the option
this repo's brief explicitly asked to be ruled out first. This workspace has
been bitten by exactly that shape before (root `feedback_hand_maintained_check_lists.md`):
the list is correct on the day it's written and silently wrong the day the
next dangerous parameter ships, because nothing forces a return visit. Method
is already a field on every `command` the rest of the CLI trusts
(`cmd.Method`), computed once in `buildCommands` straight from the spec, so
the rule needs zero maintenance as the spec grows — a future write-side query
parameter is labelled correctly the moment it's vendored in, with no PR to
this file. The alternative of trying to read intent from the parameter's own
`description` text was rejected too: descriptions are prose for a human, not a
machine-checkable contract, and matching keywords in them is the same
hand-maintained-list problem one layer down.

**Verified with the same disposable harness as the 0.46.0 entry below**: a
`zzdump_test.go` scratch file (never committed) dumped `printCommandHelp` for
every `(group, verb)` in the tree, before and after, sorted, and diffed. Only
two lines changed — `role-templates update`'s `--override_seated` and
`scopes rename`'s `--dry_run` — confirming the fix is a relabel, not a
structural change: 0 commands/verbs/flags added or removed.

**Scope note.** GET-side pagination flags (`cursor`, `limit`) keep the
`(filter)` label rather than a separate "(pagination)" category — they narrow
which rows come back exactly as a `status` or `q` filter does, and inventing
a third bucket would need its own name-based rule (is `limit` a filter or
pagination? is `sort`?) with the same rot risk this decision exists to avoid.
The method split is the one distinction the spec itself makes for free.

## 2026-09-05 — re-vendor to 0.46.0: the ADR-101 seat guard reaches `role-templates update`

**Problem.** The vendored spec (`0.44.0`) was two issuer releases behind
(`0.45.0`/issuer `v0.121.0` then `0.46.0`/issuer `v0.121.1`). `0.45.0` added
the ADR-101 seat guard to `PATCH`/`DELETE /platforms/{id}/role-templates/{templateId}`
— an `override_seated` query param plus `409 role_template_seated` and
`503 role_template_seat_check_failed`; `0.46.0` only corrected what counts as
a seat (federation bindings now count) and reworded the `409` description, no
new paths or parameters.

**Decision.** Re-vendor from `issuer/docs/swagger.yaml`, then diff the command
tree via the CLI's own `buildCommands()` (before/after, the same
`zzdump_test.go` scratch harness as the 0.44.0 entry above, never committed).

**Result: exactly one flag reaches the binary.** `role-templates update`
gains `--override_seated` (an optional query flag on the existing PATCH
command); 0 commands added/removed, 0 required-ness changes elsewhere.
`role-templates` stays create/list/update with **no `delete` verb** —
confirmed unaffected: `skipDestructive` filters every DELETE that is not an
ADR-085 §8 revocation BEFORE `buildCommands` ever classifies it, so the spec
carrying a `delete` operation on this path (it always has) was never the
reason the CLI lacked one, and re-vendoring changes nothing about that filter.
The new `409 role_template_seated` / `503 role_template_seat_check_failed`
responses are response-shape/status additions the command struct doesn't
model and needed no code change.

**No compat shim needed** — pure drop-in. `go build ./...`, `go vet ./...`
clean; `go test ./...` green, no skips introduced.

## 2026-09-04 — re-vendor to 0.44.0: a six-release catch-up that moved nothing in the command tree

**Problem.** The vendored spec was tracked as "FIVE issuer releases behind" —
that title itself was stale; the measured gap was **SIX** (`0.38.0` → `0.44.0`).

**Decision.** Re-vendor from `issuer/docs/swagger.yaml`, then diff the command
tree via the CLI's own `buildCommands()` (before/after, `zzdump_test.go`
scratch harness, never committed), per this repo's own convention of diffing
rather than inferring from a path count.

**Result: the tree does not move.** 0 commands added/removed, 0 flags renamed,
0 required-ness changes. 3 endpoints gained OPTIONAL pagination flags only
(`--cursor`/`--limit` on `service-accounts list`, `sources list`, `sso-domains
list`), tracking the issuer's pagination-input-validation rollout across 23
operations. `role-templates` (create/list/update, no delete) is unchanged,
still no `delete` verb per ADR-062 §5. The new `409 last_owner` and
`400 invalid_cursor`/`400 invalid_limit` responses are response-shape/status
additions the command struct doesn't model (method/path/params/query/body-
presence only) and needed no code change — the CLI already forwards whatever
status the issuer returns.

**No compat shim needed** — pure drop-in. `go build ./...` clean; `go test
./...` green, 12.172s, no skips introduced.

## 2026-08-30 — re-vendor to 0.37.0: a new resource group, exposed on purpose

**What.** Spec re-vendored to issuer `0.37.0`. It carries ADR-101 D1's write
side, so a NEW top-level resource group — `role-templates` — reached the binary:
`create`, `list`, `update`.

**Why it is exposed.** `TestTopLevelResourceGroupsAreReviewed` fails on any new
group until a human decides, which is the whole point of that guard: a spec
re-vendor must not be able to grow the CLI's surface silently. The decision here
is to expose it, on the same reasoning that keeps `roles` after ADR-101 — the
surface is base-realm-GATED, not RI-private. A partner who runs it gets an
honest `403 role_authoring_retired` naming the ADR-097 replacement, which is a
better outcome than a resource that simply is not there when RealmID's own
operators need it. And D1 exists precisely so RealmID can add a role WITHOUT a
release; an agent-first CLI is the natural place to script that.

**Why there is no `delete`.** ADR-062 §5 skips a destructive DELETE that is not
a revocation, so removing a template is not offered — exactly as `roles` offers
no `delete`. Worth stating because its absence looks like a derivation gap and
is not: the guard surfaced the group for review, and this is the review.

## 2026-08-30 — re-vendor to 0.36.0: the ADR predicted a resource would disappear, and the binary says otherwise

**What happened.** ADR-101's consequences list states: "**The `roles` resource
disappears from the CLI** via the spec re-vendor, since CLI commands derive from
the embedded swagger at runtime." The re-vendor happened. The resource did not
disappear.

**Why the prediction was wrong.** ADR-101 D4 gates authoring on the base realm;
it does not delete the routes. `POST /platforms/{id}/roles` and its three
siblings still exist and now answer `403 role_authoring_retired` outside
RealmID's own realm, while `GET /roles` and `disable`/`enable` are untouched and
open to every realm owner. Only `POST /platforms/{id}/starter-roles` was
actually deleted, so only `starter-roles create` left the tree.

**Decision — the CLI keeps them.** A tree that hid four commands the API still
serves would be lying about the contract, and this CLI's whole design is that
the tree IS the contract: it derives at runtime precisely so it cannot drift
from what the server offers. A user who runs `roles create` against a partner
realm should get the server's own `403` with its own explanation, which names
the replacement (product roles reach RealmID as ADR-097 scopes), rather than
"unknown command".

**The guard is what surfaced this, and it did so as a REFUSAL.**
`TestTopLevelResourceGroupsAreReviewed` failed with "resource group
`starter-roles` DISAPPEARED from the binary. A removal breaks callers silently;
confirm it was intended, then drop it from this list." That is the check working
exactly as designed — a re-vendor is a bulk import of someone else's decisions,
and the one failure mode worth blocking on is a capability vanishing without
anybody noticing. Confirming the removal is a two-line edit; NOT being told would
have been a silent break.

**Recorded in the list rather than only here**, with the `roles` non-removal
next to it, because the next person reading ADR-101 will look for the resource
to be gone and needs to find out why it is not.

## 2026-08-28 — thirteen action segments were top-level "resources" with a `create` verb; the derivation now refuses to guess

**One pass, all of them, no release.** `TODO.md` recorded that fixing one of
these was tried and reverted, because a single rename makes the tree *less*
consistent while reading as a fix. That judgement stands, and it is why this is
one change covering every case rather than fourteen small ones. It also ships
`CHANGELOG.md`, whose first entry is this break.

### RCA

**Symptom.** `realm-id revoke create` revoked a service account.
`realm-id import create` imported users. `realm-id tenant-choice create` settled
a login picker. Thirteen top-level "resources" in `realm-id --help` that name no
resource, each with the verb `create`, none of which creates anything. Three
further operations — `roles disable`, `roles enable`, `sessions revoke` — were
not merely misnamed but **absent**, and nothing said so.

**Root cause.** `deriveCommand`'s three rules were not total. A trailing static
path segment was an action if `actionVerb` named it and a **collection noun
otherwise** — the default was to assume the segment was a resource. So the
correctness of the whole tree rested on a hand-maintained allowlist being
complete, and it never was: `actionVerb` grew one segment at a time, each added
because someone happened to be looking at that path (`config` in the 2026-08-06
random-binding fix, `remove` in the 2026-08-25 amendment). Every segment nobody
had happened to look at silently took the other branch.

The *second-order* cause is worse than the naming. Two mis-derived segments
(`disable`, `enable`) appear on two different parents each, and `revoke` on two;
because the bogus group name came from the segment rather than the parent, those
pairs **collided**, and `buildCommands`' "fewest path params wins" tie-break
resolved each collision by discarding one operation. A missing allowlist entry
did not just produce a bad name, it deleted a capability.

**Why it wasn't caught.** `TestTopLevelResourceGroupsAreReviewed` *did* see all
thirteen — and pinned them, with a comment marking them "not endorsed". The
guard was working; what was missing was a rule it could fail against. It asked
"did the group set change?", which the mis-derivation answers "no" forever. No
test asked "is every segment in the spec something we have classified?", so the
unclassified state was not nameable and therefore not assertable. The three
dropped operations had no guard at all: `buildCommands` returns `dropped` and
nothing inspects it.

**Fix.** The classification is now total and the default inverted:

- `actionVerb` gains the thirteen segments. Twelve keep their own name as the
  verb (`service-accounts deactivate`); `pending` becomes `list-pending`,
  matching `mine` → `list-mine`, because `GET /domains/pending` is a filtered
  list and `domains pending` would read as an imperative.
- Collection nouns are now **derived from the spec**, not listed: a segment that
  some path follows with a further segment is being used as a collection there.
  That covers most of them and leaves a small hand-written
  `listOnlyCollections` for the eight collections with no item route
  (`audit-events`, `permissions`, `stats`, …), which the structural rule cannot
  see.
- A trailing segment in neither set is **unclassified**, and `deriveCommand`
  returns no command for it. Absent is recoverable (`realm-id api`); a
  confidently wrong command is not, and that is exactly the failure being fixed.

`me tenant-choice` is the one name that needed a judgement call: `/me/tenant-choice`
has no intermediate collection, so the parent segment is `me`. Taking the
derived answer keeps the rule uniform. The alternative — treating `/me/` as a
group prefix the way `/admin/` is treated — would have renamed
`invitations accept`/`reject`, which work today.

**Prevention.** `TestEverySpecSegmentIsClassified` walks the embedded spec,
derives the subject list from it, and fails while any trailing segment is
unclassified — so the next re-vendor that introduces one goes red and forces the
naming decision that did not happen this time. Its subject list is derived, not
hand-written, which is the property the old guard lacked; a positive control
(≥30 segments found) stops it passing on a spec that failed to load, since
"empty" is its pass condition. `TestUnclassifiedTrailingSegmentIsSkippedNotInvented`
covers the skip branch on a synthetic path — it is unreachable from the real
spec by construction, and without it the guard clause could be deleted with the
suite still green (verified: that mutation is caught only by this test).
`TestActionSegmentsDeriveOnTheirParentResource` pins all sixteen commands
positively **and** the thirteen dead group names negatively, so a regression
reports a diagnosis rather than only "a group disappeared".

### Why the two lists are still partly hand-maintained

This workspace's standing rule is to derive a check's subject list rather than
write it. `listOnlyCollections` is written by hand, and the reason is that the
alternative is worse: the structural signal for "collection" is an item route,
and eight real collections in this spec have none. A derived-only rule would
classify `audit-events` as an action and break `audit-events list`, which works.
What makes the hand-written half acceptable is that it can now only decay by
going **RED** — an unclassified segment is a test failure, not a silently
invented command. That is the same argument that justified
`TestTopLevelResourceGroupsAreReviewed` being hand-maintained, and it is the
part that was missing before: that guard could rot silently, because the
mis-derivation it was pinning looked exactly like a decision.

### Not released, deliberately

Fourteen tags exist (`v0.2.0`–`v0.3.1`; the TODO item that asked for the
changelog said twelve, written before `v0.3.0`). Every rename here breaks a
script written against any of them. Tagging is a separate act with its own
decision — there is nothing else queued behind this, and a break should not ride
out as a side effect of the commit that caused it. The break is written up in
`CHANGELOG.md` under *Unreleased* with an old → new table.

## 2026-08-27 — re-vendor to 0.33.0: the command tree moves in BOTH directions, and the §5 amendment loses its subject

**What.** `cmd/realm-id/openapi.yaml` re-vendored from issuer spec `0.32.0` to
`0.33.0` (ADR-100). This is the first re-vendor where the generated tree moves in
both directions at once, and both moves needed a decision rather than a diff.

**`scopes remove` disappears, and the 2026-08-25 amendment goes with it.** Two
days ago §5 was amended by explicit owner decision to expose a bulk, irreversible
operation the rule read on its own terms would have filtered — the reasoning
against it was kept verbatim in `spec.go` precisely because it was the cost of
the decision. ADR-100 D10 has now deleted the endpoint outright, everywhere, so
there is no operation left for the amendment to cover. **Superseded, not
reversed**: the decision was correct for the design as it stood. §5 is back to
having no exceptions beyond revocation, and the long justification is retired
from `spec.go` to `git log` — a filter that documents an endpoint nobody can call
stops being readable.

`TestScopeRemoveIsExposedAsScopesRemove` inverted into
`TestScopeRemoveIsGoneAndRenameSurvives`. It keeps `scopes rename` as the
positive control for the same reason the old test did: an absence assertion is
satisfied by a tree that failed to load.

**`user-api-keys update` appears, and must not.** ADR-100 D12's
`PUT …/user-api-keys/{id}` carries the SAME ADR-097 §E escort as the mint, and
this binary holds a user token from the device flow — so the verb would generate
cleanly, appear in `--help`, and 401 at runtime, which is worse than not
existing because the operator cannot tell a missing capability from a broken one.

**The filter is METHOD-aware, and that is the whole decision.** `skipBFFOnly`
was `POST && HasSuffix("/user-api-keys")`; the obvious widening — match the path
`/user-api-keys/` — would ALSO catch `DELETE …/user-api-keys/{id}`, the revoke,
which is the same path shape. ADR-084 §9 and the partner guide both name
revocation as the primary control for an end-user key, so a binary that could not
revoke one would contradict the documentation shipped with it. The new test
asserts both directions, and mutation-checking it (reverting the filter to the
old one-line form) fails it by name.

**Nothing else in the tree moved.** `user-api-keys list` / `revoke` and
`scopes rename` are unchanged, and the top-level resource list is byte-identical.

## 2026-08-25 (later+1) — the 9.7 MB binary is untracked, and the ignore pattern the TODO proposed is a trap

**Problem.** `cmd/realm-id/realm-id`, a compiled 9.7 MB binary, has been tracked
since `4e281ea` (2026-07-24). `.gitignore` covered `/realm-id` — anchored to the
repo root — so the `cmd/` copy was never ignored, and a `go build` run from that
directory dirties the tree with a multi-megabyte diff. Untracked with
`git rm --cached`; it is the only revision of the file, so nothing is rewritten.

**The TODO's proposed fix was wrong and that was MEASURED, not argued.** It said
to "widen the ignore to `realm-id` (unanchored)". An unanchored pattern matches
directories too, and `cmd/realm-id/` **is** a directory — so the pattern that
hides the binary also hides the package that produces it. Probed directly: with
`realm-id` unanchored, an untracked `cmd/realm-id/probe_new.go` is reported
ignored, naming that pattern. Already-tracked files keep tracking, which is
precisely why it would have looked fine on the day and broken on the next file
someone added — a silent `git add` no-op, the worst available failure for a
source file.

**Decision: spell both paths out** — `/realm-id` and `/cmd/realm-id/realm-id`.
Two lines instead of one, and neither can reach the source directory. The
alternative (`realm-id` plus a `!cmd/realm-id/` negation) re-earns the same
directory ambiguity for no gain. The reasoning is in the file as a comment,
because the next person to see two near-identical lines will want to collapse
them.

**Carry forward:** a `.gitignore` entry for a build artifact whose name matches
its package directory must be anchored. The build product and the source tree
share a name by convention in Go, so this is the normal case, not an edge one.

## 2026-08-25 (later) — the refusal was overturned the same day, and the reasoning against it is kept

**Decision (owner, 2026-08-25).** `POST /platforms/{id}/scopes/remove` ships as
`realm-id scopes remove`. The entry below refused it entry under ADR-062 §5; that
refusal stood for about an hour.

**The §5 case against exposing it was not wrong, and is preserved verbatim** —
in the entry below, in `skipDestructive`'s comment, and in the ADR amendment.
The operation is irreversible by its own spec text; under `on_empty=revoke` it
bulk-revokes keys this binary cannot re-mint, because ADR-097 §E filters the
mint; `?dry_run=true` is opt-in, which is the soft-gate shape §5 is explicitly
"stronger than"; and it selects its victims by discovery rather than by the
operator naming them. Every one of those still holds. **A filter that stops
naming what it gave up stops being reviewable**, which is why none of it was
deleted on the way to reversing the outcome.

**What the refusal overlooked.** Filtering the typed verb never removed the
capability — `realm-id api POST /platforms/<id>/scopes/remove --json …` has
always been reachable, and is the documented escape hatch for every §5
operation. So the filter did not stop the destructive act; it stopped the
*guard rails* around it, and left an operator hand-rolling the exact request
that decides whether live credentials get revoked. §5's premise is that absence
prevents the act. Here absence prevented only the safe path.

That is sharpest on the preview. `emptied` is a list of ROWS and the error
envelope is `{error, code}` with no payload, so the dry run is the ONLY surface
that can answer "which keys would this uncap?" — the question an operator must
answer before writing. A binary that could not reach it was, in practice,
pushing people toward the unguarded call.

**Recorded as an AMENDMENT to ADR-062 §5, not a bypass** (issuer `2855c0d`).
A §5 exception that lives only in a filter function is indistinguishable from a
§5 violation by anyone reading the ADR. The amendment is scoped to this one
operation and says so; `delete`, signing-key `rotate`, `suspend`/`unsuspend` and
ownership transfer stay absent.

**Implementation note that is easy to get wrong.** Dropping the path from
`skipDestructive` is not enough: `deriveCommand` treats a trailing static segment
as a collection noun unless `actionVerb` names it, so the op generates as the
bogus top-level `remove create`. `remove` joins `actionVerb`, and the guard pins
the GROUPING (`scopes` / `remove`), not merely the presence — mutation-verified:
removing it from `actionVerb` fails with the exact `remove create` shape.

**Guard.** `TestScopeRemoveIsExposedAsScopesRemove` replaces
`TestScopeRemoveIsFilteredButRenameSurvives` and is its inverse by design. It
keeps the sibling `scopes rename` as a positive control (its absence means the
spec failed to load and the test inspected nothing), asserts `--dry-run`
survives, and re-asserts that the other four destructive surfaces stay filtered.
Both mutations caught; suite 41 pass / 0 fail.

## 2026-08-25 — re-vendor the spec to 0.32.0; the one new operation is REFUSED entry, and the command tree does not move

Vendored `cmd/realm-id/openapi.yaml` from `0.30.0` to `issuer/docs/swagger.yaml`
at `0.32.0` (`go generate ./...`), and filtered the single operation it adds.

**The net effect on the binary is zero commands.** The before/after command-tree
dump is byte-identical once the filter is in. That is the finding, not a
disappointment: a `chore(spec)` commit that looks like "new capability" delivered
none, and the only thing the bump actually required was a policy decision.

### What the diff showed

One path added across the whole bump: `POST /platforms/{id}/scopes/remove`
(ADR-097 §G). Everything else in the 220-line spec diff is schemas and prose —
`RemoveScopeRequest` / `RemoveScopeResponse`, and the ADR-084 §7 amendment
rewriting what an empty `permissions_cap` means. **No existing operation changed
method, path, params or body**, which is the half of the diff that would have
been dangerous and is the half nobody thinks to check.

`scopes rename` was ALREADY present — it arrived with `0.30.0` (commit
`06b5f20`), not with this bump. Worth stating because the task that prompted this
work recorded both §F and §G as landing together.

### Why the removal is filtered rather than exposed

ADR-062 §5 states its rule as a property, not as its three named examples:
the verbs are absent so that *"a credential handed to an agent CANNOT perform an
irreversible action even if the agent tries"*, and it is explicitly *"stronger
than a `--yes` soft-gate"*.

The endpoint is that rule's subject on every count. Its own description says
**"Not reversible — neither the removal nor an accompanying revocation can be
undone"**: it deletes a scope string from every `permissions_cap` in the realm in
one transaction, and under `on_empty=revoke` it also revokes every key the
removal would uncap.

Three arguments for exposing it were considered and all fail:

- **"It ships a `?dry_run=true` preview."** The preview is OPT-IN, which is
  exactly the soft-gate shape §5 says it is stronger than. An agent omits it.
- **"It defaults to `on_empty=refuse`."** A default guards the *uncapping*
  hazard, not the irreversibility. `refuse` still permanently deletes the scope
  from every key that holds more than one.
- **"ADR-085 §8 already exempts key revocation."** That exemption's own
  justification is *"a replacement is one `create` away"* — and since ADR-097 §E
  this binary cannot mint a user API key at all (`skipBFFOnly`). A bulk revoke it
  cannot undo by re-minting is not the soft, re-mintable act §8 licensed, and it
  picks its victims by discovery rather than by the operator naming them.

`scopes rename` deliberately stays: a rename is undone by renaming back, so §5
does not reach it. The removal is not unreachable either — `realm-id api POST
/platforms/<id>/scopes/remove --json …` still works, the same escape hatch every
other §5 operation keeps. Revisit when machine-2FA/OTP step-up lands and §5
unlocks these behind `--otp`.

### The mis-derivation found on the way — reported, NOT fixed

Left unfiltered, the new operation generated as **`realm-id remove create`**: a
new top-level resource named `remove`, whose verb is `create`.

The first instinct was to add `"remove"` to `actionVerb`, which would have named
it `scopes remove`. **That was reverted after checking whether the case was
unique — it is not.** `deriveCommand` treats any trailing static segment as a
collection noun unless `actionVerb` names it, so every action segment absent from
that set already becomes a top-level resource with the verb `create`. Thirteen
commands are in that state today: you revoke a service account by running
`realm-id revoke create`, and import users with `realm-id import create`. The new
one would have been the fourteenth.

Fixing one of fourteen would have made the tree *less* consistent while reading
as a fix. Each needs its own naming decision, and renaming any of them is a
breaking change to a shipped binary — so the whole class is filed in `TODO.md`
instead. Recorded here because the correction is the useful part: the defect this
change first appeared to introduce was pre-existing and much wider.

### The guards

`TestScopeRemoveIsFilteredButRenameSurvives` asserts both halves — "remove is
absent" alone is satisfied by a tree that failed to load, so the sibling
`scopes rename` must be PRESENT for the absence to mean anything.

`TestTopLevelResourceGroupsAreReviewed` is the general one, and it is the answer
to the TODO item's actual complaint (*"nothing detects the drift"*). It pins the
set of resource groups the binary exposes and fails on any addition OR removal.

It is a **hand-maintained list, deliberately**, against this workspace's standing
rule that subject lists must be derived. The rule's target is silent decay: a
derived list answers *"is each thing we thought of still right?"*. This one
answers the question that actually went unasked — *"did the spec grow a command
nobody looked at?"* — and its only failure mode is going RED, which forces
exactly the review it exists to force. It catches removals too, which are worse
than additions: a partner's script breaks with no signal from a `chore` commit.
The thirteen mis-derived groups are pinned in it with a comment saying they are
recorded, not endorsed.

Both mutation-verified in both directions: dropping the `/scopes/remove` filter
turns both guards red (naming `remove create` in the failure message); also
filtering `/scopes/rename` turns the survives-half and the DISAPPEARED-half red.

### No version tag, and no CHANGELOG entry

**No tag was cut.** No command enters or leaves the binary, so there is nothing
for a consumer to consume; and the version is injected from the tag by
GoReleaser, which cannot run — GitHub Actions has been failing at startup
org-wide since 2026-08-16 (billing). Two commits already sit untagged past
`v0.2.11`, one of them breaking (`ea3b58d`, ADR-097 §E filtering
`user-api-keys create`); that backlog wants **`v0.3.0`** when releases resume,
and the decision belongs with whoever batches the release, not with this change.

**There is no `cli/CHANGELOG.md`.** This file's own header and `TODO.md` both
point at one and it has never existed — twelve tags with no release notes. Filed
in `TODO.md`; not backfilled here, because inventing twelve releases' worth of
notes from commit subjects would produce a document that looks authoritative and
is not.

## 2026-08-21 — `whoami` names the remedy; the countdown it asked for was both impossible and aimed at a fixed bug

`sessionHint` writes one line to STDERR when a BFF call fails with
`session_expired` / `session_missing` / `session_revoked`, naming the cause and
`realm-id auth login`. Stdout is untouched — ADR-062 makes it the
machine-readable channel.

### What the item asked for, and why none of it was built

`TODO.md` asked to *"decode the stored bearer's `exp` and print remaining
lifetime — CLI-only, small"*, after a partner hit a `401` ~38 minutes into
provisioning their prod realm (2026-06-29). Three separate things were wrong
with that.

**There is nothing to decode.** `cfg.SessionToken` is ADR-060's OPAQUE session
id plus a per-session AEAD key, not a JWT. It carries no claims.

**Nothing hands the CLI an expiry.** `POST /auth/device/token` returns exactly
`{session_token, realm_id, tenant_id, tenants}`. So the item was cross-repo, not
CLI-only.

**And the symptom no longer reproduces** — measured, not argued. Against a live
stack with `access_ttl_seconds` compressed to 1s, a BFF passthrough call made 5
seconds after login returned `200`: the passthrough self-heals an expired access
JWT and retries (`api/internal/middleware/passthrough.go:210`). A CLI session now
survives until its refresh (30d) or idle window ends, not until the access token
lapses.

**The measurement carried a positive control, and it was load-bearing**: a
silently-ignored config knob would have made the whole test vacuous — a 15-minute
token cannot expire during a 5-second sleep, so the `200` would have proved
nothing. Reading the config back was not enough either (the `v0.74.0`
`single_tenant_membership` defect stored a value that was never applied), so the
control asked the BFF's own `/token` for the resulting `expires_at`: **1 second**.

The most likely explanation for the partner's 38 minutes is that the self-heal was
**dead on arrival** — it matched an error code the issuer never sends on that
path — and was fixed on **2026-07-01**, two days after their report
(`api/DECISIONS.md:857`). Stated as the likely explanation, not a finding: the
numbers do not line up exactly (15m ≠ 38m) and nobody re-tested at the time.

### What was actually built, and why it is smaller than the ask

The BFF already emits a coded `session_expired`, and the CLI already prints the
body — so the CAUSE was on screen all along and the item's "no obvious cause" was
overstated. What was missing is the REMEDY. One stderr line, using the
`errorCode` helper that already existed.

Only the three session-lifecycle codes qualify. Hinting "log in again" after a
PERMISSION failure would send the operator round a loop that cannot help,
relabelling an authorization problem as an authentication one.

### Mutation testing found a gap in the tests, not in the code

Four mutations. Moving the hint to stdout failed immediately. **Dropping the
status guard and dropping the code switch both left the suite GREEN.**

The cause is worth keeping: every case varied status and code *together*
(401+session code, 403+permission code), so the suite pinned the CONJUNCTION by
accident and neither half on its own. **A test set that only ever moves two
variables in lockstep cannot tell which one the code reads.**

Two cases close it — a `401` with a non-session code, and a session envelope
under a non-401 status. The second needed a realistic fixture, and this codebase
supplies one: the documented **GoFr typed-nil→206 trap**, where a handler
returning a helper's `(typedNilData, err)` pair collapses a 4xx into a `206`
carrying a real error envelope. So a genuine `session_expired` body really can
arrive under a success-class status — and hinting there would tell the operator
their session is dead at the moment it demonstrably is not. All four mutations
now fail.

## 2026-08-06 — re-vendor the spec to 0.24.0; `platforms describe` costs a `cp`

The vendored `openapi.yaml` was pinned at spec `0.20.0` while the issuer had
reached `0.24.0`. Re-vendored (the `//go:generate` line in `spec.go` is the
whole procedure) and reviewed the resulting command-tree diff rather than just
the endpoint that motivated it — a re-vendor pulls in four versions of drift.

**Net effect: three commands added, none removed, none renamed.**
`platforms describe` (`GET /platforms/{id}`), `admin platforms describe`
(`GET /admin/platforms/{id}`), and `invitations accept` (the ADR-095 endpoint
that shipped in issuer `v0.83.0`). The diff was taken between two builds that
BOTH carried the `set-config` fix below, so it isolates spec drift.

**Why this closes a "needs an SDK wrapper" item.** `sdk/TODO.md` recorded
`GET /platforms/{id}` as owed to the partner SDKs because "it is the read the
CLI's `platforms describe` needs". The CLI does not use the Go SDK at all —
`go.mod` requires only `gopkg.in/yaml.v3`, and requests go through its own
`newRequest`. Commands are DERIVED from the embedded spec at runtime by
`buildCommands`, and `deriveCommand` already maps a trailing `{param}` + GET to
`describe`. So the feature needed no SDK, no new resource type and no `SPEC.md`
change — it needed a file copy.

**Consequence for the SDK item:** with its only named consumer served, adding a
partner-facing `platforms` resource to go/ts/java has no identified caller.
Recorded as closed-unless-asked in `sdk/TODO.md` rather than left open, because
an item that describes work nobody needs is indistinguishable from one that is
merely unstarted.

## 2026-08-06 — `platforms set-config` bound to GET or PATCH at random, per run

**RCA — a write command that sometimes performed a read**

**Symptom** — `realm-id platforms set-config` was bound to `GET
/platforms/{id}/config` on some invocations and `PATCH` on others, from the
SAME binary and the SAME embedded spec. Observed directly: eight consecutive
runs of one build printed the GET summary five times and the PATCH summary
three times. On a run that bound GET, the command accepts the operator's
config values, issues a read, and reports success — the change silently does
not happen. (That impact is read off the code path; it was not executed
against a live issuer.)

**Root cause** — `actionVerb` mapped a trailing path segment to a verb using
the SEGMENT ALONE, ignoring the HTTP method: `case "config": return
"set-config", true`. `/platforms/{id}/config` serves both a GET (issuer
v0.52.0) and a PATCH, so both derived the identical `(group, verb)` key
`platforms set-config`. `buildCommands` resolves such a collision by keeping
the variant with the FEWEST path params — but these two are the same path, so
their param counts are equal, the comparison `len(c.Params) < len(prev.Params)`
is false, and it keeps whichever arrived first. That order comes from ranging
`pi.byMethod()`, a Go map, whose iteration order is deliberately randomized.

**Why it wasn't caught** — three reinforcing reasons, and the third is the
general one:
1. `TestDeriveCommand` is a table of hand-picked `(method, path)` cases and
   nobody added a `/config` row. It could only ever cover the pairs someone
   thought of — the hand-maintained-subject-list failure, again.
2. Every test asserted `deriveCommand` in ISOLATION, where the bug is
   invisible: `deriveCommand("GET", …)` and `deriveCommand("PATCH", …)` each
   return a stable answer. The defect only exists in `buildCommands`, where the
   two answers COLLIDE, and nothing tested that function's output was stable.
3. Randomized failures do not look like failures. A 50/50 binding presents as
   "it worked yesterday", which reads as user error rather than a bug.

**Fix** — `actionVerb` is method-aware for `config`: `GET` → `get-config`,
writes → `set-config`. Verified this renames nothing else: `config` is the only
action segment in the whole spec carrying more than one non-DELETE method, and
the only other GET-bearing action paths (`/domains/resolve`, `/platforms/mine`)
already map to `resolve` / `list-mine`. `isAction` calls this with an empty
method purely to ask "is this a verb segment?" and still answers true.

**Prevention** — `TestBuildCommandsIsDeterministic` builds the command tree 51
times and fails if any `(group, verb)` binds to a different `(method, path)`
than the first run. It is deliberately NOT a list of known collisions: it walks
whatever the embedded spec contains, so a future colliding path is caught
without anyone remembering to add a case — which is exactly what did not happen
here. It also guards the re-vendor: a spec bump that introduces a collision now
fails the build instead of shipping a coin-flip. `t.Fatal` on an empty command
set stops it passing vacuously if the spec ever fails to parse.

**Not fixed here, deliberately** — the collision RESOLUTION is still silent for
genuinely different paths (the platform- vs tenant-scoped variants it was
written for). Those are deterministic, because they differ in param count, so
they are out of scope for this bug; the dropped variants stay reachable via
`realm-id api`.

## 2026-08-05 — service mode never worked, and the test was holding it that way

**RCA — `REALM_ID_API_KEY` typed commands always 401'd**

**Symptom** — every typed command run in Service mode (`REALM_ID_API_KEY=rk_live_…`)
failed against the issuer with `401 invalid bearer`. Only session mode
(device flow → BFF passthrough) had ever worked, so the CLI's entire
non-interactive path — the one the README recommends for a long provisioning
run, precisely because a device-login session expires mid-sequence — was dead.

**Root cause** — `resolveCredential` sent the raw `rk_live_…` as
`Authorization: Bearer`, on an in-code claim that "the issuer accepts it as a
platform credential". It does not, and never did: `requireAuth` runs the bearer
through `LocalVerifier.Verify`, which rejects anything that is not a 3-part JWT,
and `LookupByPresented` is reachable only from `/auth/login`, the user-api-key
exchange and the integration mint. The api key is a **bootstrap** credential
under the ADR-051 two-endpoint surface — it is exchanged for a platform JWT, it
is not itself a bearer. The CLI skipped the exchange.

Not an ADR-089 regression: this lane never held a refresh token.

**Why it wasn't caught** — `TestResolveCredential` asserted
`bearer == "rk_live_1"`. **The test encoded the implementation and therefore
protected the bug**: it passed for as long as service mode was broken, and would
have failed the moment someone fixed it. A test that restates what the code does
cannot discover that what the code does is wrong. There was also no test that
ever put a server on the other end of service mode, so nothing observed the 401.

**Fix** — `resolveCredential` now exchanges the key at
`POST /auth/login {grant_type: platform_api_key, api_key: …}` and bears the
returned `access_token`. It returns an error rather than an empty bearer when
the exchange fails, and carries the issuer's own response body — a bare "401"
leaves a user unable to tell a bad key from a bad URL.

The token is cached in a process global, not the config file. A CLI invocation
runs one command, so that is at most one exchange per run with nothing to expire
against. Persisting it was rejected: per ADR-089 this lane returns **no refresh
token** — the api key *is* the renewable credential — so writing the JWT to disk
would add a second bearer at rest and buy nothing, since re-exchanging costs one
request and cannot fail in a way that holding a stale token would fix.

**Prevention** — the replacement test asserts the CONTRACT against an httptest
server that behaves like the issuer: the exchange path, grant type and key, that
the bootstrap call carries **no** Authorization header (the key travels in the
body), that the resulting bearer is the JWT and explicitly **not** the raw key,
and that a second resolve does not re-exchange. Mutation-verified — restoring
the old behaviour fails it with the message naming the defect. A failure-path
test pins that a rejected key surfaces the issuer's body.

The README's "it uses that platform key" line is corrected in the same change;
it was the doc half of the same false premise.

**Still open** (`TODO.md`): the CLI cannot yet present the ADR-088 escort bearer
plus a forwarded `X-User-Token` for on-behalf calls, which is what "the CLI can
act as the BFF" needs. This fix makes service mode work for platform-authority
commands; it does not make the CLI a BFF.

## 2026-07-24 — Re-sync vendored spec for owner-required tenant create (ADR-073 Amendment C)

**Problem.** The issuer now requires an inline `owner` on `POST
/platforms/{pid}/tenants` (`owner_user_id` is `NOT NULL`, ADR-076) and accepts
optional bring-your-own `id` + `created_at`. The CLI's command tree is generated
from the vendored `openapi.yaml`, which still described the old ownerless body.

**Decision.** Re-ran `go generate` to re-vendor `issuer/docs/swagger.yaml`
(→ spec `0.15.0`). **No CLI code change was needed** — the body is supplied
generically (`--json` / `--field k=v` / `key:=rawjson` / stdin), so the new
nested `owner` object flows through `--field owner:='{...}'` unchanged. Added a
`tenants create` example to the README so users don't hit `owner_required`
blind. The typed tree stays in lockstep with the contract by construction; the
only maintenance was the spec re-sync + the doc example.

## 2026-07-10 — Cover the device-login "approval-failed" poll branch

**Problem.** The device-login poll loop (`authLogin`, `cmd/realm-id/main.go`)
already distinguishes an approval-side failure (`approval_needs_app`,
`login_failed`, `approval_failed`, …) from a genuine `expired_token`/deadline
via its `switch` `default` branch — the fix that stops approval errors
masquerading as "expired" (BFF records the real reason on the device record;
the CLI surfaces it). But that `default` branch had **no test**, so a
regression that collapsed approval errors back into an "expired"/"timed out"
message would pass CI.

**Decision.** Add `TestAuthLogin_ApprovalFailed` (real message surfaced,
asserts the output is NOT "expired"/"timed out") and
`TestAuthLogin_ApprovalFailed_EmptyMessage` (the `approval failed (<code>)`
fallback), mirroring the existing `TestAuthLogin_AccessDenied` harness. No
production code changed — this closes the coverage gap only.

**Why not more.** The BFF + CLI production paths were already validated as
correct end-to-end (project validation pass, 2026-07-10); the only gap was the
missing regression guard.
