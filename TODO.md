# TODO — cli (`realm-id`)

> **Open and actionable only.** Work that is decided-but-not-now lives in
> [`BACKLOG.md`](BACKLOG.md); anything needing an ADR or an owner ruling lives
> in [`OPEN-QUESTIONS.md`](OPEN-QUESTIONS.md); closed and retired records live
> in [`TODO-ARCHIVE.md`](TODO-ARCHIVE.md). An entry belongs here only if
> someone could pick it up today and finish it.


Open work only; shipped items live in `CHANGELOG.md` / git tags.

> **Re-verified 2026-09-13 against the tree. The previous note here was half
> stale and is replaced.** It was dated 2026-08-03, claimed "all four items
> still stand", and survived both the fix that closed one of them and the
> sweeps that closed two others.
>
> - **CLOSED — `resolveCredential` does NOT send the raw `rk_live_…` as a
>   bearer.** `cmd/realm-id/commands.go:325` performs the ADR-051 exchange
>   (`POST /auth/login {grant_type: platform_api_key}`) and bears the returned
>   platform JWT; the raw key is only ever the `api_key` BODY field. Fixed
>   2026-08-05 — **two days after the note asserting otherwise was written.**
>   The record is in [`TODO-ARCHIVE.md`](TODO-ARCHIVE.md), including the part
>   worth remembering: the old `TestResolveCredential` asserted
>   `bearer == "rk_live_1"`, so it restated the implementation and would have
>   failed the moment anyone fixed the bug it was protecting.
> - **STILL OPEN (re-checked 2026-10-17) — `authWhoami` (`cmd/realm-id/main.go`) prints `/me`
>   verbatim with no `exp` decode.** The CLI decodes `exp` NOWHERE. Note the
>   partial mitigation, so it is not re-derived: `sessionHint` prints
>   a re-login hint, but only on a **401** carrying `session_expired`,
>   `session_missing` or `session_revoked` — reactive, after expiry has
>   already bitten, and it never says when a live session will expire.
>
> Both line numbers in the old note had also drifted (`commands.go:312-317`
> and `main.go:501-512` no longer point at either function).

## Device-flow DX (Traide integration feedback, 2026-06-29)

Surfaced provisioning the Traide prod realm via CLI device login
(`../tally-helper/docs/realmid-integration-process-feedback-2026-06-29.md` §1).
The docs side is handled (`README.md`: re-auth, `REALM_ID_API_KEY` for long runs,
warning against concurrent `auth login`); these are the code fixes.
- [ ] **Distinguish "this code was already consumed by another session" from
  "unknown or expired"** on the `/device` approval page.
  ⚠️ **RE-SCOPED 2026-08-24 — the original premise is STALE.** It read "the
  approval page doesn't show *which* run/code it's authorizing"; it does, and
  has: `ui/web/src/DeviceApprove.tsx:227-230` renders the code under
  `data-testid="device-user-code"`, and `:68` already surfaces "This
  authorization code is unknown or has expired. Start the login again in your
  terminal." What remains is only the one distinction above — a consumed code
  and an unknown one produce the same sentence, and the two call for different
  operator actions. Original entry, kept for its context:
> ~~**Bind the `/device` approval page to a specific `device_code`**~~
> (cross-repo: issuer + `ui/web`, not CLI-only). The approval page doesn't show
> *which* run/code it's authorizing, so running `auth login` in two terminals and
> approving one while watching the other's poller looks like an indefinite hang
> (`authorization_pending` forever) — Traide filed false "STILL-BROKEN" reports
> over exactly this self-inflicted race. Fix: have the page display/confirm the
> `device_code` (or `user_code`) being approved, and/or surface "this code was
> already consumed by another session" instead of silent pending. Touches the
> issuer `/auth/device/approve` surface + `ui/web/src/main.tsx` `/device` branch.
> *(Partially mitigated: `cli/v0.2.7` added a hard OS-lockfile singleton for
> `auth login`, so the CLI itself can no longer produce two live codes on one
> machine. The multi-machine / stale-tab case remains.)*

## Broken today

> ⚠️ **THIS SECTION HOLDS OPEN ITEMS — read to the bottom.** They are below the
> FIXED-notes, not above them. The mis-derived
> `create` commands and the missing `CHANGELOG.md` were CLOSED 2026-08-28 and
> are recorded at the bottom as struck records.
>
> **This banner said "THIS SECTION IS EMPTY" until 2026-08-28**, which stopped
> being true on 2026-08-25 when those three were filed under it. It was written
> on 2026-08-21 for the opposite failure — the heading alone reading as a live
> pool of bugs when everything under it was fixed — and then survived the
> additions unchanged. **A banner that tells a sweep to skip a section is a
> claim with a date on it, and this one outlived its truth by three days**; it
> is the same shape as the root `TODO.md` items stranded under a RETIRED
> heading (umbrella `DECISIONS.md` 2026-08-28, TODO sweep). Keep it accurate or
> delete it — a stale "nothing here" is worse than no banner, because it is
> believed.

- [ ] `cmd/realm-id/spec.go` — Expose `realm-id messaging` (ADR-115). Owner ruling 2026-10-17: build it; the secret is read from stdin or an interactive prompt, never a flag; ships in the next cli release. Hidden via skipBFFOnly until then
- [ ] `README.md:30` — the From-source install line says `go install github.com/Realm-ID/cli/cmd/realm-id@latest`, but `go.mod` names the module `realmid.dev/cli`, and `realmid.dev/cli?go-get=1` serves no Go import tag. Go normally refuses such a mismatch, so the command probably fails. INFERRED from reading `go.mod` and the README, NOT run. Run it from a clean directory; if it fails, change the README to a working install route (or rename the module, which is an owner call).
- [ ] `scripts/check_secrets.py` — the secret scan does not read annotated tag messages, so a secret written in one would be published unscanned. The fix belongs in the shared scanner; change it there, then re-vendor this copy. Do not edit the vendored scanner here.

## Tracked privately

Some items for this repo are tracked in a private tracker.

- [ ] `README.md`, `cmd/realm-id/*.go` comments and tests, `setup/examples/` — references to private ruling numbers point at material readers of this repo cannot see. Replace each with the rule it stands for.
