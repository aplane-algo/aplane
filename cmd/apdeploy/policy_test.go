// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
)

const policyDeployment = `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: finance-signer, role: signer}
  control: {endpoint: finance-cosigner, role: cosigner}
keys:
  vault.treasury: {key_type: native.ed25519, policy: policies/treasury.json}
  vault.hot: {key_type: native.ed25519, policy: inherit}
  control.guard: {key_type: aplane.witness-ed25519.v1, policy: policies/guard.json}
`

// policyFiles writes a deployment whose policies name its keys as
// @node.label, and returns its directory.
func policyFiles(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"deployment.yaml": policyDeployment,
		"policies/treasury.json": policytest.Signer(t, "@vault.treasury", `{"transaction_types": {"*": "reject", "pay": "allow"},
			"transfer_policy": {"routes": [{"id": "to-hot", "networks": ["localnet"], "sources": ["@vault.treasury"], "assets": ["algo"], "destinations": ["@vault.hot"],
			"limits": {"localnet": {"algo": {"reject_above": "500000"}}}}]}}`),
		"policies/guard.json": policytest.Cosigner(t, "@control.guard", `{"transaction_types": {"*": "reject", "pay": "allow"},
			"transfer_policy": {"routes": [{"id": "any", "networks": ["localnet"], "sources": ["@vault.treasury"], "assets": ["algo"], "destinations": ["*"]}]},
			"external_sources": {"ops": {"base_url": "https://ops.example.com"}},
			"external_checks": [{"id": "switch", "source": "ops", "scope": "request", "networks": ["*"], "path": "/on", "require": [{"pointer": "/on", "op": "eq", "bool": true}]}]}`),
		"on.json":  `{"on": true}`,
		"off.json": `{"on": false}`,
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// The policy commands read a deployment's policy files as the tools do, with
// no credential directory, and name each key as the file does.
func TestPolicyCommands(t *testing.T) {
	t.Setenv("APCLIENT_DATA", "")
	dir := policyFiles(t)
	file, treasury := filepath.Join(dir, "deployment.yaml"), filepath.Join(dir, "policies", "treasury.json")

	got := runApdeploy(t, "", "policy", "check", file, treasury)
	if got.code != exitOK || !strings.Contains(got.stdout, "0 error(s), 2 warning(s); checked against built-in networks and assets only") ||
		!strings.Contains(got.stdout, `policies/treasury.json /transfer_policy/routes/0/networks/0: warning: network "localnet"`) {
		t.Fatalf("check = %+v", got)
	}
	got = runApdeploy(t, "", "policy", "check", "--json", file, treasury)
	var report policyauthor.CheckReport
	if err := json.Unmarshal([]byte(got.stdout), &report); err != nil || got.code != exitOK || report.Files[0].Key != "@vault.treasury" {
		t.Fatalf("check --json = %+v, %v", got, err)
	}

	got = runApdeploy(t, "", "policy", "explain", file, treasury)
	if got.code != exitOK || !strings.HasPrefix(got.stdout, "Signer key document for @vault.treasury\n") ||
		!strings.Contains(got.stdout, "to-hot: from @vault.treasury to @vault.hot, assets algo, on localnet") {
		t.Fatalf("explain = %+v", got)
	}

	try := func(more ...string) outcome {
		return runApdeploy(t, "", append([]string{"policy", "try", file, treasury, "--from", "@vault.treasury", "--to", "@vault.hot", "--network", "localnet"}, more...)...)
	}
	if got = try("--amount", "500000"); got.code != exitOK || !strings.Contains(got.stdout, `policies/treasury.json (signer document "@vault.treasury"): `) ||
		strings.Contains(got.stdout, "reject_above") || !strings.Contains(got.stdout, "assumed:\n  - ") {
		t.Fatalf("try within the limit = %+v", got)
	}
	if got = try("--amount", "500001"); got.code != exitOK || !strings.Contains(got.stdout, "  [transfer_policy:to-hot:reject_above] ") {
		t.Fatalf("try over the limit = %+v", got)
	}
	var tried policyauthor.TryReport
	for flags, outcome := range map[string]string{
		"--amount 500000":                    "default",
		"--amount 1 --asset-id 7":            "reject",
		"--fee 30000":                        "default",
		"--close-to self":                    "reject",
		"--rekey-to self":                    "reject",
		"--clawback-from self --asset-id 7":  "reject",
		"--rekey-to @vault.hot --rekey-held": "default",
	} {
		args := strings.Fields(strings.ReplaceAll(flags, "self", "@vault.hot"))
		got = try(append(args, "--json")...)
		if err := json.Unmarshal([]byte(got.stdout), &tried); err != nil || tried.Outcome != outcome {
			t.Errorf("try %s = %+v, %v; want %s", flags, got, err, outcome)
		}
	}
	got = try("--fee", "30000", "--json")
	if !strings.Contains(got.stdout, "fee as entered: 30000 microAlgos") {
		t.Errorf("try --fee = %+v", got)
	}

	// A cosigner's external check is judged on the answer in a file.
	guard := filepath.Join(dir, "policies", "guard.json")
	for answer, outcome := range map[string]string{"": "conditional_approve", "on.json": "approve", "off.json": "reject"} {
		args := []string{"policy", "try", file, guard, "--from", "@vault.treasury", "--to", "@vault.hot", "--network", "localnet", "--json"}
		if answer != "" {
			args = append(args, "--answer", "switch="+filepath.Join(dir, answer))
		}
		got = runApdeploy(t, "", args...)
		if err := json.Unmarshal([]byte(got.stdout), &tried); err != nil || tried.Outcome != outcome {
			t.Errorf("try with %q = %+v, %v; want %s", answer, got, err, outcome)
		}
	}
	got = runApdeploy(t, "", "policy", "try", file, guard, "--from", "@vault.treasury", "--to", "@vault.hot", "--network", "localnet")
	if !strings.Contains(got.stdout, "still to decide, with no answer given:\n  switch, ") {
		t.Errorf("try with no answer = %+v", got)
	}
}

// A file that is no policy document fails with its problems; anything else
// refused is bad input.
func TestPolicyCommandRefusals(t *testing.T) {
	t.Setenv("APCLIENT_DATA", "")
	dir := policyFiles(t)
	file, treasury := filepath.Join(dir, "deployment.yaml"), filepath.Join(dir, "policies", "treasury.json")
	valid, err := os.ReadFile(treasury)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(treasury, []byte(strings.Replace(string(valid), `"max_fee_microalgos": "0"`, `"max_fee_microalgos": 0`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"explain", "try"} {
		got := runApdeploy(t, "", "policy", verb, file, treasury, "--from", "@vault.treasury", "--to", "self", "--network", "localnet")
		if verb == "explain" {
			got = runApdeploy(t, "", "policy", verb, file, treasury)
		}
		if got.code != exitFailed || !strings.Contains(got.stderr, "apdeploy: policies/treasury.json is no valid policy document\n  policies/treasury.json /max_fee_microalgos: error: ") {
			t.Errorf("%s of an invalid document = %+v", verb, got)
		}
	}
	if got := runApdeploy(t, "", "policy", "check", file, treasury); got.code != exitFailed || !strings.Contains(got.stdout, "1 error(s)") {
		t.Errorf("check of an invalid document = %+v", got)
	}

	guard := filepath.Join(dir, "policies", "guard.json")
	try := []string{"policy", "try", file, guard, "--from", "@vault.treasury", "--to", "@vault.hot", "--network", "localnet"}
	for name, args := range map[string][]string{
		"no verb":                {"policy"},
		"another verb":           {"policy", "fmt", file, guard},
		"no policy file":         {"policy", "check", file},
		"a third file":           {"policy", "check", file, guard, guard},
		"a try flag for check":   {"policy", "check", file, guard, "--from", "@vault.treasury"},
		"json for explain":       {"policy", "explain", file, guard, "--json"},
		"try with no network":    try[:len(try)-2],
		"try with no sender":     {"policy", "try", file, guard, "--to", "@vault.hot", "--network", "localnet"},
		"try with no receiver":   {"policy", "try", file, guard, "--from", "@vault.hot", "--network", "localnet"},
		"a fee that is no fee":   append(try, "--fee", "x"),
		"an answer that is none": append(try, "--answer", "switch"),
		"an answer not there":    append(try, "--answer", "switch="+filepath.Join(dir, "nothing.json")),
		"an answer to no check":  append(try, "--answer", "nothing="+filepath.Join(dir, "on.json")),
		"a clawback of ALGO":     append(try, "--clawback-from", "@vault.hot"),
		"an amount not digits":   append(try, "--amount", "1.5"),
		"held with no rekey":     append(try, "--rekey-held"),
		"an unknown key":         {"policy", "try", file, guard, "--from", "@vault.nobody", "--to", "self", "--network", "localnet"},
		"a file not named":       {"policy", "check", file, filepath.Join(dir, "on.json")},
		"a file outside":         {"policy", "check", file, filepath.Join(t.TempDir(), "x.json")},
		"no deployment":          {"policy", "check", filepath.Join(dir, "none.yaml"), guard},
	} {
		got := runApdeploy(t, "", args...)
		if got.code != exitUsage || got.stderr == "" {
			t.Errorf("%s: apdeploy %v = %+v, want exit %d", name, args, got, exitUsage)
		}
		// What apdeploy can tell from the arguments alone ends in a usage
		// line, after what is wrong with a flag.
		usage := map[string]string{"no verb": "", "another verb": "", "no policy file": "", "a third file": "",
			"a try flag for check": "apdeploy: policy check takes no --from\n", "json for explain": "apdeploy: policy explain takes no --json\n",
			"try with no network": "apdeploy: policy try needs --from, --to and --network\n", "try with no sender": "apdeploy: policy try needs --from, --to and --network\n",
			"try with no receiver": "apdeploy: policy try needs --from, --to and --network\n", "held with no rekey": "apdeploy: --rekey-held needs --rekey-to\n"}
		if before, ok := usage[name]; ok != strings.HasPrefix(got.stderr, before+"usage: apdeploy policy ") {
			t.Errorf("%s: stderr %q", name, got.stderr)
		}
		if name == "an amount not digits" && !strings.HasPrefix(got.stderr, `invalid value "1.5" for flag -amount: not decimal digits below 2^64`) {
			t.Errorf("%s: stderr %q", name, got.stderr)
		}
	}
}
