// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/chzyer/readline"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/deployapp"
	"github.com/aplane-algo/aplane/internal/deployapp/fakenode"
	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/neteditor"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

const coldAddress = "AEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAKE3PRHE"

const meshNetwork = `aplane network v1

network mainnet
signer  vault

account a, b, c : ed25519 anchor, guarded by falcon
account d       : falcon, unrestricted

a, b, c may send algo to each other
a       may send algo to cold
a, b, c may be rekeyed only to d
a, b, c fee at most 0.01 algo
`

const treasuryNetwork = `aplane network v1

network mainnet
signer   vault
cosigner control

account till     : ed25519, unrestricted
account treasury : falcon, bounded

treasury may send algo to cold
treasury needs control for payments
treasury may never be rekeyed
treasury fee at most 0.02 algo
`

// deployShell is a shell at an interactive prompt, with a scratch data
// directory whose aliases have cold.
type deployShell struct {
	t     *testing.T
	state *REPLState
	dir   string
	file  string
	// vault and control are the nodes behind the endpoints of those names, once
	// serve is called, and urls their addresses.
	vault, control *fakenode.Node
	urls           map[string]string
}

func newDeployShell(t *testing.T, network string) *deployShell {
	t.Helper()
	dir := t.TempDir()
	store := cache.NewStore(dir)
	aliases := cache.LoadAliasCacheFromStore(store)
	aliases.Aliases = map[string]string{"cold": coldAddress}
	if err := aliases.SaveCacheLocked(); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.NewEngine("testnet", engine.WithCacheStore(store), engine.WithDataDir(dir), engine.WithAliasCache(aliases))
	s := &deployShell{t: t, dir: dir, file: filepath.Join(t.TempDir(), "mesh.net"), urls: map[string]string{}}
	s.state = &REPLState{App: apshellapp.New(eng, cfg, dir), DataDir: dir}
	s.state.CommandRegistry = s.state.initCommandRegistry()
	if network != "" {
		s.write(network)
	}
	return s
}

func (s *deployShell) write(network string) {
	s.t.Helper()
	if err := os.WriteFile(s.file, []byte(network), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

// serve puts a fake signer and a fake cosigner behind SSH, with this client's
// key enrolled.
func (s *deployShell) serve() *deployShell {
	s.t.Helper()
	s.vault, s.control = fakenode.New(noderole.RoleSigner), fakenode.New(noderole.RoleCosigner)
	s.vault.AddMeshKeyTypes()
	s.control.AddKeyType(signerapi.KeyTypeInfo{KeyType: witness.Falcon1024V1})
	s.urls["vault"], s.urls["control"] = s.vault.ServeEndpoint(s.t, s.dir, "vault"), s.control.ServeEndpoint(s.t, s.dir, "control")
	return s
}

// interrupted is a Ctrl-C typed at a prompt.
const interrupted = "^C"

// run types line, answers its prompts, and returns what the terminal shows. An
// answer that begins with "another editor adds " does that to the file, and says
// yes.
func (s *deployShell) run(line string, answers ...string) (string, error) {
	s.t.Helper()
	var out strings.Builder
	prompt := ""
	s.state.SetOutput(&out)
	s.state.SetPrompt = func(p string) { prompt = p }
	s.state.LineReader = func() (string, error) {
		out.WriteString(prompt)
		if len(answers) == 0 {
			out.WriteString("\n")
			return "", io.EOF
		}
		answer := answers[0]
		answers = answers[1:]
		out.WriteString(answer + "\n")
		if text, ok := strings.CutPrefix(answer, "another editor adds "); ok {
			data, err := os.ReadFile(s.file)
			if err != nil {
				s.t.Fatal(err)
			}
			s.write(string(data) + text + "\n")
			return "y", nil
		}
		if answer == interrupted {
			return "", readline.ErrInterrupt
		}
		return answer, nil
	}
	err := typed(s.t, s.state, line)
	if len(answers) != 0 {
		s.t.Fatalf("%s left %q unread:\n%s", line, answers, out.String())
	}
	return out.String(), err
}

// ok is run of a command that ends without an error.
func (s *deployShell) ok(line string, answers ...string) string {
	s.t.Helper()
	out, err := s.run(line, answers...)
	if err != nil {
		s.t.Fatalf("%s = %v\n%s", line, err, out)
	}
	return out
}

func (s *deployShell) aliases() map[string]string {
	return cache.LoadAliasCacheFromStore(cache.NewStore(s.dir)).Aliases
}

var fingerprintPattern = regexp.MustCompile(`SHA256:[A-Za-z0-9+/]{43}`)

// stable is text with what differs each run, the nodes' ports and every
// fingerprint, replaced.
func (s *deployShell) stable(text string) string {
	for name, url := range s.urls {
		text = strings.ReplaceAll(text, url, "ssh://"+name+":PORT")
	}
	text = strings.ReplaceAll(text, filepath.Dir(s.file)+"/", "")
	return fingerprintPattern.ReplaceAllString(text, "SHA256:FINGERPRINT")
}

// A treasury with a cosigner goes from empty nodes to in place: each apply shows
// the file and the plan, asks once, and stops where the operators review.
func TestDeployFromEmptyNodes(t *testing.T) {
	s := newDeployShell(t, treasuryNetwork).serve()
	requireDeployGolden(t, "plan", s.stable(s.ok("deploy plan "+s.file)))
	if writes := append(s.vault.Writes(), s.control.Writes()...); len(writes) != 0 {
		t.Fatalf("a plan wrote %q", writes)
	}
	requireDeployGolden(t, "status_pending", s.stable(s.ok("deploy status "+s.file)))

	requireDeployGolden(t, "apply_1", s.stable(s.ok("deploy apply "+s.file, "y", "y")))
	if aliases := s.aliases(); len(aliases) != 2 || aliases["mesh-till"] == "" {
		t.Fatalf("aliases = %v", aliases)
	}
	for run := 2; ; run++ {
		s.vault.Approve()
		s.control.Approve()
		plan, err := deployapp.New(s.dir).Plan(t.Context(), s.file)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(plan.Ops, func(op deployapp.Op) bool { return op.Status != deployapp.StatusMatched }) {
			break
		}
		if run > 5 {
			t.Fatalf("not in place after five runs: %+v", plan.Ops)
		}
		if out := s.ok("deploy apply "+s.file, "y", "y"); strings.Contains(out, "mesh-till") {
			t.Fatalf("a saved alias is offered again:\n%s", out)
		}
	}
	out := s.ok("deploy apply " + s.file)
	if strings.Contains(out, "[y/N]") || !strings.Contains(out, "0 writes sent") {
		t.Fatalf("an apply with nothing to write:\n%s", out)
	}
	requireDeployGolden(t, "status_converged", s.stable(s.ok("deploy status "+s.file)))
}

// Only a yes applies, and only to what was shown.
func TestDeployApplyAsks(t *testing.T) {
	s := newDeployShell(t, "aplane network v1\nnetwork mainnet\nsigner vault\naccount x : ed25519, unrestricted\n").serve()
	for _, answer := range []string{"", "n", "apply", interrupted} {
		out := s.ok("deploy apply "+s.file, answer)
		if !strings.Contains(out, "mesh.net\n  aplane network v1\n  network mainnet\n  signer vault\n") || !strings.Contains(out, "gen:vault.x") ||
			!strings.Contains(out, "Apply this? [y/N]: ") || !strings.HasSuffix(out, "Not applied: nothing was written.\n") {
			t.Fatalf("answered %q:\n%s", answer, out)
		}
	}
	out, err := s.run("deploy apply "+s.file, "another editor adds account y : ed25519, unrestricted")
	if err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("a file changed after its plan = %v\n%s", err, out)
	}
	if writes := s.vault.Writes(); len(writes) != 0 {
		t.Fatalf("writes = %q", writes)
	}
}

// The new accounts' names are saved for a yes only, and a name or an account with
// an alias is left as it is.
func TestDeployOffersAliasesOnce(t *testing.T) {
	const two = "aplane network v1\nnetwork mainnet\nsigner vault\naccount x, y : ed25519, unrestricted\n"
	s := newDeployShell(t, two).serve()
	if out := s.ok("deploy apply "+s.file, "y", "n"); !strings.Contains(out, "mesh-x") || strings.Contains(out, "Saved") || len(s.aliases()) != 1 {
		t.Fatalf("a no saves %v:\n%s", s.aliases(), out)
	}
	s = newDeployShell(t, two).serve()
	if out := s.ok("deploy apply "+s.file, "y", "yes"); !strings.Contains(out, "Save them as aliases? [y/N]: yes\nSaved mesh-x, mesh-y.\n") {
		t.Fatalf("a yes:\n%s", out)
	}
	if known, err := s.state.App.SaveNewAliases(t.Context(), []deployapp.SuggestedAlias{
		{Name: "mesh-x", Address: coldAddress}, {Name: "other", Address: s.aliases()["mesh-y"]},
	}); err != nil || len(known) != 0 || len(s.aliases()) != 3 {
		t.Fatalf("saved %v, %v: %v", known, err, s.aliases())
	}
}

// A node that has not turned "may deploy" on is named, with the key and where its
// operator allows it.
func TestDeployNamesNodesThatDoNotAllowIt(t *testing.T) {
	s := newDeployShell(t, treasuryNetwork).serve()
	s.vault.SetMayDeploy(false)
	s.control.SetMayDeploy(false)
	out := s.stable(s.ok("deploy plan "+s.file) + s.ok("deploy status "+s.file))
	for _, node := range []string{"vault", "control"} {
		for _, want := range []string{
			node + `'s operator turns on "may deploy" for this client's key SHA256:FINGERPRINT in apadmin (or: apadmin clients deploy on SHA256:FINGERPRINT)`,
			node + `'s operator turns on "may deploy" for this client's key in apadmin, as shown above.`,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("no %q in:\n%s", want, out)
			}
		}
	}
}

func TestDeployShow(t *testing.T) {
	s := newDeployShell(t, meshNetwork)
	requireDeployGolden(t, "show", s.ok("deploy show "+s.file))
	// No node is an endpoint yet: that is for the commands that read them.
	for _, command := range []string{"plan", "apply", "status", "finish"} {
		if out, err := s.run("deploy " + command + " " + s.file); err == nil || !strings.Contains(err.Error(), "vault") {
			t.Errorf("%s with no endpoint = %v\n%s", command, err, out)
		}
	}
	s.write(strings.Replace(meshNetwork, "to cold", "to warm", 1) + "a, b can pay c\n")
	for _, command := range []string{"show", "plan", "apply", "status", "finish"} {
		out, err := s.run("deploy " + command + " " + s.file)
		if err == nil || out != "" || !strings.Contains(err.Error(), "the network file is not valid:\n  line ") ||
			!strings.Contains(err.Error(), "\n  line 13: not a statement of the language") {
			t.Errorf("%s of a bad file = %v\n%s", command, err, out)
		}
	}
}

func TestDeployUsage(t *testing.T) {
	s := newDeployShell(t, meshNetwork)
	for _, line := range []string{"deploy", "deploy show", "deploy build " + s.file, "deploy show " + s.file + " again"} {
		if _, err := s.run(line); err == nil || err.Error() != "usage: "+deployUsage {
			t.Errorf("%s = %v", line, err)
		}
	}
	if _, err := s.run("deploy show " + filepath.Join(s.dir, "mesh.yaml")); err == nil || !strings.Contains(err.Error(), ".net") {
		t.Errorf("a file that is no network file = %v", err)
	}
}

// Only a line a person typed at an interactive prompt deploys: nothing a script,
// JavaScript, a model or an MCP client sends reaches a node.
func TestDeployRunsOnlyWhenTyped(t *testing.T) {
	s := newDeployShell(t, "aplane network v1\nnetwork mainnet\nsigner vault\naccount x : ed25519, unrestricted\n").serve()
	state := s.state
	state.LineReader = func() (string, error) { t.Error("a prompt was read"); return "y", nil }
	script := filepath.Join(t.TempDir(), "deploy.apshell")
	for _, sub := range []string{"edit", "show", "plan", "apply", "status", "finish"} {
		line := "deploy " + sub + " " + s.file
		cmd, err := parseShellCommand(line)
		if err != nil {
			t.Fatal(err)
		}
		// What the fallback prompt, which reads no answers, runs.
		if _, err := state.executeCommandResult(cmd); !errors.Is(err, errDeployNotInteractive) {
			t.Errorf("%s from the fallback prompt = %v", sub, err)
		}
		if err := os.WriteFile(script, []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := s.runQuiet("script " + script); err == nil && !strings.Contains(out, errDeployNotInteractive.Error()) {
			t.Errorf("%s in a script:\n%s", sub, out)
		}
		if text := mcpResultText(t, mcpExecuteCommand(state, cmd, false)); !strings.Contains(text, "not available via MCP") {
			t.Errorf("MCP execute %s = %q", sub, text)
		}
	}
	noPrompt := newDeployShell(t, meshNetwork)
	if err := typed(t, noPrompt.state, "deploy show "+noPrompt.file); !errors.Is(err, errDeployNotInteractive) {
		t.Errorf("deploy without a prompt = %v", err)
	}
	if writes := s.vault.Writes(); len(writes) != 0 {
		t.Fatalf("writes = %q", writes)
	}
}

// A model has the same execute and JavaScript, in an ask and in a chat.
func TestDeployIsClosedToModels(t *testing.T) {
	for _, chat := range []bool{false, true} {
		s := newDeployShell(t, "aplane network v1\nnetwork mainnet\nsigner vault\naccount x : ed25519, unrestricted\n").serve()
		apply := "deploy apply " + s.file
		state, plugins, _ := newAskTestState(t,
			askCalls(executeCall(apply), executeCall("deploy finish "+s.file), jsCall(`plugin("deploy", "apply", "`+s.file+`")`)),
			askAnswer("Done."),
		)
		state.App.DataDir = s.dir
		if chat {
			chatSend(t, openChat(t, state), "Deploy it.")
		} else {
			state.LineReader = askAnswers(t, "y")
			if err := typed(t, state, "ask deploy it"); err != nil {
				t.Fatal(err)
			}
		}
		var results []string
		for _, message := range plugins.requests[1].Request.Messages {
			if message.Role == "tool" {
				results = append(results, *message.Content)
			}
		}
		if len(results) != 3 || !strings.Contains(results[0], "not available via MCP") || !strings.Contains(results[1], "not available via MCP") ||
			!strings.Contains(results[2], `"isError":true`) || len(s.vault.Writes()) != 0 {
			t.Errorf("chat %v: writes %q, results %q", chat, s.vault.Writes(), results)
		}
	}
}

// runQuiet is run without answers and with the reader the test set.
func (s *deployShell) runQuiet(line string) (string, error) {
	s.t.Helper()
	var out strings.Builder
	s.state.SetOutput(&out)
	err := typed(s.t, s.state, line)
	return out.String(), err
}

// The pane of apconsole shows the editor itself, and asks apply's questions through
// its own prompt.
func TestDeployInAPane(t *testing.T) {
	s := newDeployShell(t, "aplane network v1\nnetwork mainnet\nsigner vault\naccount x : ed25519, unrestricted\n").serve()
	session := &Session{state: s.state}
	answers := []string{"y", "n"}
	var prompts []string
	var shown strings.Builder
	session.SetProgressLine(func(text string) { shown.WriteString(text + "\n") })
	session.SetInteractiveLinePromptContext(func(_ context.Context, prompt string) (string, error) {
		if len(answers) == 0 {
			t.Fatalf("an unexpected prompt %q", prompt)
		}
		prompts = append(prompts, prompt)
		answer := answers[0]
		answers = answers[1:]
		return answer, nil
	})
	session.SetNetworkEditor(func(_ context.Context, editor neteditor.Model) error {
		inEditor(editor, end, "account y : ed25519, unrestricted", save, leave)
		return nil
	})
	for _, line := range []string{"deploy edit ", "deploy apply "} {
		if output, _, err := session.ExecuteLineCaptured(line + s.file); err != nil {
			t.Fatalf("%s: %v\n%s%s", line, err, shown.String(), output)
		}
	}
	if want := "Apply this? [y/N]: |Save them as aliases? [y/N]: "; strings.Join(prompts, "|") != want {
		t.Fatalf("prompts = %q", prompts)
	}
	if text := shown.String(); !strings.Contains(text, "gen:vault.y") || len(s.vault.Keys()) != 2 {
		t.Fatalf("shown:\n%s", text)
	}
}

// With several networks, status counts the rekeys on each, and finish says which
// are left on another.
func TestDeployOnSeveralNetworks(t *testing.T) {
	s := newDeployShell(t, strings.NewReplacer("network mainnet", "network mainnet, testnet", "a, b, c", "a, b", ": falcon,", ": ed25519,").Replace(meshNetwork)).serve()
	s.vault.SetAttended(true)
	for range 5 {
		if _, err := deployapp.New(s.dir).Apply(t.Context(), s.file, func(deployapp.Proposal) bool { return true }); err != nil {
			t.Fatal(err)
		}
	}
	s.vault.PassMinute()
	chain := s.vault.Chain(t, "testnet")
	for _, key := range s.vault.Keys() {
		chain.Balances[key.Address] = 5_000_000
	}
	cfg, err := config.LoadConfig(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.NewEngine("testnet", engine.WithCacheStore(cache.NewStore(s.dir)), engine.WithDataDir(s.dir), engine.WithAlgodClient(chain.Client))
	s.state.App = apshellapp.New(eng, cfg, s.dir)
	t.Cleanup(eng.Disconnect)
	if _, err := s.state.App.ConnectEndpointAlias(t.Context(), "vault", nil, nil); err != nil {
		t.Fatal(err)
	}
	out := s.ok("deploy finish "+s.file, "y", "y")
	for _, want := range []string{
		"rekey:mainnet/@vault.a  to make later  it is on mainnet\n",
		"Network     testnet\n",
		"\nThere are rekeys to make on mainnet: type \"network mainnet\", then deploy finish mesh.net again.\n",
	} {
		if !strings.Contains(s.stable(out), want) {
			t.Fatalf("finish does not say %q:\n%s", want, s.stable(out))
		}
	}
	s.vault.PassMinute()
	if out := s.ok("deploy status " + s.file); !strings.Contains(out, "2 of 4 rekeys made (mainnet 0 of 2, testnet 2 of 2)\n") {
		t.Fatalf("status:\n%s", out)
	}
	if out := s.ok("deploy show " + s.file); !strings.Contains(out, "Networks mainnet, testnet, signer vault") {
		t.Fatalf("show:\n%s", out)
	}
	// One left alone here does not hide those elsewhere.
	keys := s.vault.Keys()
	a := keys[slices.IndexFunc(keys, func(key signerapi.KeyInfo) bool { return key.Label == "a" })]
	s.vault.Rekey("testnet", a.Address, coldAddress)
	s.vault.PassMinute()
	out = s.ok("deploy finish " + s.file)
	for _, want := range []string{"the list says why. deploy status", "\nThere are rekeys to make on mainnet: type"} {
		if !strings.Contains(out, want) {
			t.Fatalf("finish does not say %q:\n%s", want, out)
		}
	}
}

// finish says what is missing, then what each account lacks, then asks about one
// rekey at a time, and once more takes up where it stopped.
func TestDeployFinish(t *testing.T) {
	s := newDeployShell(t, strings.NewReplacer("a, b, c", "a, b", ": falcon,", ": ed25519,").Replace(meshNetwork)).serve()
	out, err := s.run("deploy finish " + s.file)
	if err == nil || err.Error() != "nothing was rekeyed: "+apshellapp.ErrNotInPlace.Error() {
		t.Fatalf("finish on an empty signer = %v", err)
	}
	requireDeployGolden(t, "finish_not_in_place", s.stable(out))

	s.vault.SetAttended(true)
	for range 5 {
		if _, err := deployapp.New(s.dir).Apply(t.Context(), s.file, func(deployapp.Proposal) bool { return true }); err != nil {
			t.Fatal(err)
		}
	}
	s.vault.PassMinute()
	chain := s.vault.Chain(t, "mainnet")
	eng := engine.NewEngine("mainnet", engine.WithCacheStore(cache.NewStore(s.dir)), engine.WithDataDir(s.dir), engine.WithAlgodClient(chain.Client))
	cfg, err := config.LoadConfig(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	s.state.App = apshellapp.New(eng, cfg, s.dir)
	t.Cleanup(eng.Disconnect)
	if _, err := s.run("deploy finish " + s.file); err == nil || !strings.Contains(err.Error(), `Type "connect"`) {
		t.Fatalf("finish while not connected = %v", err)
	}
	if _, err := s.state.App.ConnectEndpointAlias(t.Context(), "vault", nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, key := range s.vault.Keys() {
		chain.Balances[key.Address] = 0
		if key.Label == "a" {
			chain.Balances[key.Address] = 5_000_000
		}
	}
	requireDeployGolden(t, "finish_unfunded", s.stable(s.ok("deploy finish "+s.file, "")))
	requireDeployGolden(t, "finish_made", s.stable(s.ok("deploy finish "+s.file, "y")))
	s.vault.PassMinute()
	for address := range chain.Balances {
		chain.Balances[address] = 5_000_000
	}
	chain.SetLost(true)
	out, err = s.run("deploy finish "+s.file, "y")
	if err == nil || !strings.HasPrefix(err.Error(), "vault.b was not seen to be rekeyed, and may still be: ") || !strings.HasSuffix(err.Error(), "Run deploy finish again: it reads the chain first") {
		t.Fatalf("finish whose answer was lost = %v", err)
	}
	requireDeployGolden(t, "finish_stopped", s.stable(out))
	if out := s.ok("deploy finish " + s.file); strings.Contains(out, "[y/N]") || !strings.Contains(out, "No rekey is left to make.") {
		t.Fatalf("finish with nothing left:\n%s", out)
	}
}
