package main

import (
	"reflect"
	"strings"
	"testing"
)

// `roles list` holds two routes: the platform's catalog, and one tenant's (owner ruling
// 2026-12-16). Only an explicit --tenant selects the second.
func TestRolesList_RouteByFlag(t *testing.T) {
	cases := []struct {
		name, savedTenant string
		args              []string
		wantPath          string
	}{
		{"platform", "", []string{"--platform", "plt_1"}, "GET /api/platforms/plt_1/roles"},
		{"platform by --id", "", []string{"--id", "plt_1"}, "GET /api/platforms/plt_1/roles"},
		{"tenant", "", []string{"--tenant", "ten_1"}, "GET /api/tenants/ten_1/roles"},
		{"tenant inline", "", []string{"--tenant=ten_1"}, "GET /api/tenants/ten_1/roles"},
		{"saved tenant does not select the tenant route", "ten_saved", []string{"--platform", "plt_1"}, "GET /api/platforms/plt_1/roles"},
		{"flag beats saved tenant", "ten_saved", []string{"--tenant", "ten_1"}, "GET /api/tenants/ten_1/roles"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newBFF(t, nil)
			if tc.savedTenant != "" {
				cfg, err := loadConfig()
				if err != nil {
					t.Fatal(err)
				}
				cfg.Tenant = tc.savedTenant
				if err := saveConfig(cfg); err != nil {
					t.Fatal(err)
				}
			}
			_, stderr, code := runCLI(t, append([]string{"roles", "list"}, tc.args...)...)
			if code != exitOK {
				t.Fatalf("exit = %d, want 0; stderr: %s", code, stderr)
			}
			if got := f.paths(); !reflect.DeepEqual(got, []string{tc.wantPath}) {
				t.Errorf("requests = %v, want exactly [%s]", got, tc.wantPath)
			}
		})
	}
}

func TestRolesList_TenantPassesItsFilters(t *testing.T) {
	f := newBFF(t, nil)
	if _, stderr, code := runCLI(t, "roles", "list", "--tenant", "ten_1", "--limit", "5", "--cursor", "c1"); code != exitOK {
		t.Fatalf("exit = %d; stderr: %s", code, stderr)
	}
	got := f.find("GET", "/api/tenants/ten_1/roles")
	if len(got) != 1 || got[0].Query.Get("limit") != "5" || got[0].Query.Get("cursor") != "c1" {
		t.Errorf("want one call with limit=5 and cursor=c1, got %+v", got)
	}
}

// Two lists named at once, or an empty --tenant (an unset shell variable), must not be guessed.
func TestRolesList_AmbiguousTenantExitsUsage(t *testing.T) {
	for _, args := range [][]string{
		{"--tenant", "ten_1", "--platform", "plt_1"},
		{"--tenant", "ten_1", "--id", "plt_1"},
		{"--tenant", ""},
		{"--tenant", "", "--platform", "plt_1"},
	} {
		f := newBFF(t, nil)
		_, stderr, code := runCLI(t, append([]string{"roles", "list"}, args...)...)
		if code != exitUsage || !strings.Contains(stderr, "--tenant") {
			t.Errorf("%v: exit = %d, stderr %q; want exit %d naming --tenant", args, code, stderr, exitUsage)
		}
		if n := len(f.all()); n != 0 {
			t.Errorf("%v: sent %d requests, want none", args, n)
		}
	}
}

func TestRolesList_HelpShowsBothRoutes(t *testing.T) {
	out, _, code := runCLI(t, "roles", "list", "--help")
	if code != exitOK {
		t.Fatalf("exit = %d", code)
	}
	for _, want := range []string{"/platforms/{id}/roles", "/tenants/{id}/roles", "--tenant"} {
		if !strings.Contains(out, want) {
			t.Errorf("help lacks %q:\n%s", want, out)
		}
	}
}

// Every reviewed variant must exist in the embedded spec, and nothing else may carry one:
// a re-vendor that drops the route goes red here instead of losing the flag silently.
func TestTenantVariantsMatchTheSpec(t *testing.T) {
	tr, err := loadTree()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for g, verbs := range tr.byGroup {
		for v, c := range verbs {
			if c.ByTenant != nil {
				got[g+" "+v] = c.ByTenant.Path
			}
		}
	}
	if want := map[string]string{"roles list": "/tenants/{id}/roles"}; !reflect.DeepEqual(got, want) {
		t.Errorf("tenant variants = %v, want %v", got, want)
	}
}
