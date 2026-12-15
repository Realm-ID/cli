SHELL := /bin/sh
.DEFAULT_GOAL := help

# One definition per check: a make target. The pre-push hook runs `make prepush`
# (PREPUSH_CHECKS, then LOCAL_CHECKS); .github/workflows/ci.yml runs every
# PREPUSH_CHECKS and CI_ONLY_CHECKS entry as `make <target>`. scripts/test_ci_gate.py
# fails when the two lists and the workflow disagree. See DECISIONS.md for why.
#
# PREPUSH_CHECKS: fast, no suites. LOCAL_CHECKS: need this laptop (the secret scan reads
# the pushed commits). CI_ONLY_CHECKS: the suites, run in GitHub CI and never by the hook.
PREPUSH_CHECKS := gofmt vet changelog-order workflow-lint workflow-parity todo-hygiene
LOCAL_CHECKS   := secrets tag-gate
CI_ONLY_CHECKS := build test script-tests gate-tests secrets-selftest needs-green
CHECKS         := $(PREPUSH_CHECKS) $(CI_ONLY_CHECKS)
REPO_SLUG      := Realm-ID/cli

.PHONY: help prepush check ci release-check pin-freshness install-hooks tools-gitleaks $(CHECKS) $(LOCAL_CHECKS)

help: ## List available targets
	@echo "Targets:"
	@echo "  prepush        what the pre-push hook runs: $(PREPUSH_CHECKS) $(LOCAL_CHECKS)."
	@echo "                 By hand: make prepush PUSH_TAG_COUNT=0"
	@echo "  <check>        any one of: $(CHECKS)"
	@echo "                 (the suites run in GitHub CI; the same target name reproduces one job)"
	@echo "  release-check  VERSION=x.y.z, the release-time changelog gate, runnable before the tag exists"
	@echo "  install-hooks  git config core.hooksPath .githooks"

# The hook exports PUSH_KIND (branch or tag), PUSH_TAG_COUNT, PUSH_RANGES_FILE and PUSH_TAGS_FILE.
# A tag-only push skips the lint checks: the green CI run on the tagged commit covers them.
prepush:
	@if [ "$$(git config core.hooksPath 2>/dev/null)" != ".githooks" ]; then \
	  echo "prepush: warning: pre-push hook not installed; run 'make install-hooks'"; fi
	@case "$${PUSH_KIND:-branch}" in \
	  branch) list="$(PREPUSH_CHECKS) $(LOCAL_CHECKS)" ;; \
	  tag) list="$(LOCAL_CHECKS)"; \
	    echo "prepush: tag-only push: lint checks skipped, the green CI run on the tagged commit covers them" ;; \
	  *) echo "prepush: PUSH_KIND must be branch or tag, got '$$PUSH_KIND'"; exit 2 ;; \
	esac; \
	total=$$(set -- $$list; echo $$#); \
	start=$$(date +%s); n=0; for t in $$list; do \
	  echo "== prepush: $$t"; \
	  make --no-print-directory $$t || { echo "prepush: FAILED at target '$$t' ($$n of $$total checks passed before it)"; exit 1; }; \
	  n=$$((n+1)); \
	done; echo "prepush: OK, $$n of $$total checks ran and passed, $$(( $$(date +%s) - start ))s"

check ci:
	@echo 'make $@ is retired: the hook runs `make prepush`; the suites run in GitHub CI. By hand: `make prepush PUSH_TAG_COUNT=0`' >&2; exit 2

# gofmt -l derives the file list from the tree, so a drifted file nobody named is found.
# Printed before failing so the log names the files, not the count.
gofmt:
	@unformatted=$$(gofmt -l cmd) || exit 1; \
	if [ -n "$$unformatted" ]; then echo "$$unformatted"; gofmt -d cmd; exit 1; fi

vet:
	go vet ./...

build:
	go build ./...

# -race was measured clean before it was added (2026-09-05: 0 races, one package).
test:
	go test -race ./...

changelog-order:
	./scripts/changelog-hygiene.sh order

# Fleet workflow-preflight (.workflow-preflight.json): actionlint + shellcheck at the
# pinned versions with a canary and the SHA-pin check; parity proves every CI job is
# mapped to a step this gate runs. Parity needs the pinned Go toolchain, so CI runs it
# in the job that sets that Go up.
workflow-lint:
	python3 scripts/workflow_preflight.py lint

workflow-parity:
	python3 scripts/workflow_preflight.py parity
	python3 scripts/workflow_preflight.py caches

todo-hygiene:
	python3 scripts/todo_hygiene.py

# This repo's checker-script tests: a broken checker must fail as a broken checker, never as
# a false finding. revendor-spec.sh REFUSES to vendor the issuer spec from anything but a
# release tag, and its self-test proves the refusal still fires. The vendored copy's own
# integrity gate is a Go test (cmd/realm-id/spec_contract_test.go), covered by `make test`.
script-tests:
	./scripts/revendor-spec.sh selftest
	./scripts/setup-pin_test.sh
	./scripts/pin-freshness.sh selftest
	./scripts/pin-freshness_test.sh
	python3 scripts/test_workflow_preflight.py
	python3 scripts/test_command_calls.py
	python3 scripts/test_hookaudit.py
	python3 scripts/test_todo_hygiene.py
	python3 scripts/test_release_workflow.py

# The gate's own tests: lists, ci.yml shape, the pre-push hook.
gate-tests:
	python3 scripts/test_ci_gate.py
	python3 scripts/test_pre_push_hook.py
	python3 scripts/test_tag_gate.py
	python3 scripts/test_require_green.py

# Scans the commits being pushed (PUSH_RANGES_FILE); fails closed when gitleaks is missing.
secrets: tools-gitleaks
	python3 scripts/check_secrets.py --root .

tools-gitleaks:
	python3 scripts/check_secrets.py --install

secrets-selftest:
	python3 scripts/test_check_secrets.py

# Release tags only (PUSH_TAG_COUNT and PUSH_TAGS_FILE come from the hook; by hand, with no tag
# to check: make tag-gate PUSH_TAG_COUNT=0, or make tag-gate TAG=v1.2.3). Each tag must be
# annotated, pass `make release-check` on its own commit, and have a green ci.yml run on GitHub.
tag-gate:
	python3 scripts/tag_gate.py --root . --repo $(REPO_SLUG)

needs-green:
	python3 scripts/check_needs_green.py

# Mirrors release.yml's `changelog` job: the tag about to be pushed must already have
# its own CHANGELOG.md entry. release.yml only learns this AFTER the tag is pushed and
# immutable; this lets it be fixed before that point. The goreleaser job itself needs
# network + GITHUB_TOKEN and is out of scope for a local gate.
release-check:
	@if [ -z "$(VERSION)" ]; then \
		echo "usage: make release-check VERSION=x.y.z" >&2; \
		exit 2; \
	fi
	./scripts/changelog-hygiene.sh tag "v$(VERSION)"
	./scripts/pin-freshness.sh check

# WARN-only freshness check for the vendored issuer spec pin (needs gh or a sibling issuer checkout;
# prints its own `skip:` reason otherwise). Run by `release-check` so every release sees the drift;
# not part of the pre-push gate: it reads the network and must never gate a push.
pin-freshness:
	./scripts/pin-freshness.sh check

install-hooks:
	git config core.hooksPath .githooks
	@echo "core.hooksPath -> .githooks (pre-push now runs 'make prepush')"
