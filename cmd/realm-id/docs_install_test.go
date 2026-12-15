package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Go refuses `go install <path>@<version>` when go.mod declares another module path, so an install
// line that names the GitHub path fails for every reader. Until the module path itself can be
// fetched, the README must build from a clone.
func TestReadmeFromSourceInstallWorks(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^module (\S+)$`).FindSubmatch(mod)
	if m == nil {
		t.Fatal("no module line in go.mod")
	}
	module := string(m[1])
	readme := readmeText(t)
	for _, in := range regexp.MustCompile(`go install (\S+)@\S+`).FindAllStringSubmatch(readme, -1) {
		if in[1] != module && !strings.HasPrefix(in[1], module+"/") {
			t.Errorf("README.md says `%s`, but go.mod names the module %q: go refuses it", in[0], module)
		}
	}
	for _, want := range []string{
		"git clone https://github.com/Realm-ID/cli",
		"go build -o realm-id ./cmd/realm-id",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md From source never shows `%s`", want)
		}
	}
}
