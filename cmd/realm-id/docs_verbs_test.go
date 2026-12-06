package main

import (
	"os"
	"strings"
	"testing"
)

// The README is the first thing an agent reads; a verb it never mentions might as well not exist.
// Hand-written verbs are read from the CLI's own usage text, generated ones from the spec-derived
// registry, so neither list is typed here by hand.

func readmeText(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReadmeNamesEveryUsageVerb(t *testing.T) {
	readme := readmeText(t)
	_, stderr, _ := runCLI(t, "help")
	checked := 0
	for _, ln := range strings.Split(stderr, "\n") {
		if !strings.HasPrefix(ln, "  realm-id ") {
			continue
		}
		cmd := strings.TrimSpace(ln[len("  realm-id "):])
		if i := strings.Index(cmd, "  "); i >= 0 {
			cmd = cmd[:i]
		}
		f := strings.Fields(cmd)
		if len(f) < 2 || strings.ContainsAny(f[1], "<[") {
			continue // a bare command or a placeholder form, not a verb
		}
		checked++
		if want := f[0] + " " + f[1]; !strings.Contains(readme, want) {
			t.Errorf("README.md never mentions `realm-id %s` (listed in usage)", want)
		}
	}
	if checked < 10 {
		t.Fatalf("examined only %d usage verbs; the parser is broken", checked)
	}
}

func TestReadmeNamesTheMutatingTenantAndUserKeyVerbs(t *testing.T) {
	readme := readmeText(t)
	cmds, _, err := buildCommands()
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, c := range cmds {
		have[strings.Join(c.Group, " ")+" "+c.Verb] = true
	}
	for _, want := range []string{"tenants set-owner", "tenants delete", "user-api-keys update"} {
		if !have[want] {
			t.Errorf("`%s` is no longer a registered verb; update this test", want)
			continue
		}
		if !strings.Contains(readme, "realm-id "+want) {
			t.Errorf("README.md never mentions `realm-id %s`", want)
		}
	}
	outDocumented := false
	for _, ln := range strings.Split(readme, "\n") {
		if strings.Contains(ln, "platform-keys create") && strings.Contains(ln, "--out") {
			outDocumented = true
		}
	}
	if !outDocumented {
		t.Errorf("README.md never shows `--out` on a `platform-keys create` line")
	}
}
