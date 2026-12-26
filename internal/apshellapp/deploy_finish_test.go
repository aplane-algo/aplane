// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/deployapp"
	"github.com/aplane-algo/aplane/internal/deployapp/fakenode"
	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

var coldAddress, strangeAddress = types.Address{2}.String(), types.Address{3}.String()

var guardedNetwork = `aplane network v1
network mainnet
signer vault
account a, b : ed25519 anchor, guarded by falcon
a, b may send algo to each other
a, b fee at most 0.01 algo
a, b may be rekeyed only to ` + coldAddress + "\n"

// finishRun is an app whose one signer holds everything a file of two guarded
// accounts asks for, before any rekey, and is connected to it.
type finishRun struct {
	t     *testing.T
	app   *App
	path  string
	vault *fakenode.Node
	chain *fakenode.Chain
	// address and guard are each account's address and its guard's.
	address, guard map[string]string
	// answers are the person's, in order; none is a no. onAsk runs at a
	// question, before its answer.
	answers  []bool
	onAsk    func()
	asked    []string
	reviewed *FinishDeploymentResult
	// beforeRun runs once a run's minute has begun.
	beforeRun func()
	made      int
}

func newFinishRun(t *testing.T) *finishRun { return newFinishRunOf(t, guardedNetwork) }

func newFinishRunOf(t *testing.T, network string) *finishRun {
	t.Helper()
	dir := t.TempDir()
	f := &finishRun{t: t, path: filepath.Join(t.TempDir(), "mesh.net"), vault: fakenode.New(noderole.RoleSigner), address: map[string]string{}, guard: map[string]string{}}
	if err := os.WriteFile(f.path, []byte(network), 0o600); err != nil {
		t.Fatal(err)
	}
	f.vault.AddMeshKeyTypes()
	f.vault.ServeEndpoint(t, dir, "vault")
	f.chain = f.vault.Chain(t, "mainnet")
	cfg, err := config.LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.NewEngine("mainnet", engine.WithCacheStore(cache.NewStore(dir)), engine.WithDataDir(dir), engine.WithAlgodClient(f.chain.Client))
	f.app = New(eng, cfg, dir)
	f.vault.SetAttended(true)
	for range 5 {
		if _, err := f.app.Deployer().Apply(t.Context(), f.path, func(deployapp.Proposal) bool { return true }); err != nil {
			t.Fatal(err)
		}
	}
	status, err := f.app.Deployer().Status(t.Context(), f.path)
	if err != nil || !status.InPlace() {
		t.Fatalf("not in place: %v %+v", err, status.Plan.Ops)
	}
	for _, step := range status.HumanSteps {
		if step.Code == deployapp.StepRekey {
			name := strings.TrimPrefix(step.Name, "vault.")
			f.address[name], f.guard[name] = step.Account, step.TargetAddress
			f.chain.Balances[step.Account], f.chain.Balances[step.TargetAddress] = 5_000_000, 0
		}
	}
	f.connect()
	f.vault.PassMinute()
	return f
}

func (f *finishRun) connect() {
	f.t.Helper()
	if _, err := f.app.ConnectEndpointAlias(f.t.Context(), "vault", nil, nil); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(f.app.eng.Disconnect)
}

// run is one deploy finish, with answers.
func (f *finishRun) run(answers ...bool) (FinishDeploymentResult, error) {
	f.answers, f.asked, f.reviewed, f.made = answers, nil, nil, 0
	f.vault.PassMinute()
	if f.beforeRun != nil {
		f.beforeRun()
	}
	return f.app.FinishDeployment(f.t.Context(), FinishDeploymentRequest{
		Path:   f.path,
		Review: func(result FinishDeploymentResult) { result.Rekeys = slices.Clone(result.Rekeys); f.reviewed = &result },
		Agree: func(rekey DeployRekey) bool {
			f.asked = append(f.asked, strings.TrimPrefix(rekey.Step.Name, "vault."))
			if f.onAsk != nil {
				f.onAsk()
			}
			if len(f.answers) == 0 {
				return false
			}
			answer := f.answers[0]
			f.answers = f.answers[1:]
			return answer
		},
		Made: func(*RekeyCommandResult) { f.made++ },
	})
}

// require checks where a run left a and b, which it asked about, and that the
// chain was sent the rekeys of sent alone.
func (f *finishRun) require(result FinishDeploymentResult, a, b DeployRekeyState, asked string, sent ...string) {
	f.t.Helper()
	states := map[string]DeployRekey{}
	for _, rekey := range result.Rekeys {
		states[strings.TrimPrefix(rekey.Op.ID, "rekey:mainnet/@vault.")] = rekey
	}
	if len(states) != 2 || states["a"].State != a || states["b"].State != b {
		f.t.Fatalf("a is %d (%s) and b %d (%s), want %d and %d", states["a"].State, states["a"].Detail, states["b"].State, states["b"].Detail, a, b)
	}
	if got := strings.Join(f.asked, " "); got != asked {
		f.t.Fatalf("asked about %q, want %q", got, asked)
	}
	var want []string
	for _, name := range sent {
		want = append(want, f.address[name])
	}
	if rekeyed := f.chain.Rekeyed(); !slices.Equal(rekeyed, want) {
		f.t.Fatalf("rekeyed %q, want %q", rekeyed, want)
	}
}

func TestFinishMakesEachRekeyAgreedTo(t *testing.T) {
	f := newFinishRun(t)
	result, err := f.run(true, true)
	if err != nil {
		t.Fatal(err)
	}
	f.require(result, DeployRekeyMade, DeployRekeyMade, "a b", "a", "b")
	if f.made != 2 || f.reviewed == nil || !f.reviewed.Has(DeployRekeyReady) {
		t.Fatalf("made %d, reviewed %+v", f.made, f.reviewed)
	}
	status, err := f.app.Deployer().Status(t.Context(), f.path)
	if err != nil || status.State != deployapp.StateConverged {
		t.Fatalf("state = %s, %v", status.State, err)
	}
	// Run again, it reads the chain and has nothing to ask, connected or not.
	f.app.eng.Disconnect()
	result, err = f.run()
	if err != nil {
		t.Fatal(err)
	}
	f.require(result, DeployRekeyDone, DeployRekeyDone, "", "a", "b")
}

// Each network has rekeys of its own, which finish makes while apshell is on it.
func TestFinishMakesTheRekeysOfItsNetwork(t *testing.T) {
	f := newFinishRunOf(t, strings.Replace(guardedNetwork, "network mainnet", "network testnet, mainnet", 1))
	require := func(result FinishDeploymentResult, err error, asked string, testnet, mainnet DeployRekeyState) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Rekeys) != 4 || strings.Join(f.asked, " ") != asked {
			t.Fatalf("asked about %q, want %q, of %+v", f.asked, asked, result.Rekeys)
		}
		for _, rekey := range result.Rekeys {
			if want := map[string]DeployRekeyState{"testnet": testnet, "mainnet": mainnet}[rekey.Op.Network]; rekey.State != want {
				t.Fatalf("%s is %d (%s), want %d", rekey.Op.ID, rekey.State, rekey.Detail, want)
			}
		}
	}
	result, err := f.run(true, true)
	require(result, err, "a b", DeployRekeyElsewhere, DeployRekeyMade)

	if _, err = f.run(true, true); !errors.Is(err, ErrFinishElsewhere) || !strings.Contains(err.Error(), `Type "network testnet"`) || f.asked != nil {
		t.Fatalf("finish with only another network's left = %v, asked %q", err, f.asked)
	}
	testnet := f.vault.Chain(t, "testnet")
	testnet.Balances = f.chain.Balances
	if err := f.app.eng.SetNetwork(t.Context(), "testnet", testnet.Client); err != nil {
		t.Fatal(err)
	}
	result, err = f.run(true, true)
	require(result, err, "a b", DeployRekeyMade, DeployRekeyDone)
	if len(f.chain.Rekeyed()) != 2 || !slices.Equal(f.chain.Rekeyed(), testnet.Rekeyed()) {
		t.Fatalf("rekeyed %q on mainnet and %q on testnet", f.chain.Rekeyed(), testnet.Rekeyed())
	}
	if status, err := f.app.Deployer().Status(t.Context(), f.path); err != nil || status.State != deployapp.StateConverged {
		t.Fatalf("state = %s, %v", status.State, err)
	}
}

// While a rekey of apshell's own network is not made, finish stays there and says
// why, though others are ready elsewhere.
func TestFinishStaysOnItsNetwork(t *testing.T) {
	for name, stop := range map[string]func(*finishRun){
		"reads spent": func(f *finishRun) { f.vault.SpendChainReads(18) },
		"left alone": func(f *finishRun) {
			for _, account := range f.address {
				f.vault.Rekey("mainnet", account, strangeAddress)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFinishRunOf(t, strings.Replace(guardedNetwork, "network mainnet", "network testnet, mainnet", 1))
			f.beforeRun = func() { stop(f) }
			result, err := f.run()
			if err != nil || f.reviewed == nil || len(result.Rekeys) != 4 {
				t.Fatalf("finish = %v, reviewed %+v", err, f.reviewed)
			}
			for _, rekey := range result.Rekeys {
				want := map[string]DeployRekeyState{"testnet": DeployRekeyElsewhere, "mainnet": DeployRekeyLeft}[rekey.Op.Network]
				if rekey.State != want || rekey.State == DeployRekeyLeft && rekey.Detail == "" {
					t.Fatalf("%s is %d (%s), want %d", rekey.Op.ID, rekey.State, rekey.Detail, want)
				}
			}
		})
	}
}

// A no ends the run, and the next one goes on from what the chain shows.
func TestFinishEndsAtANo(t *testing.T) {
	f := newFinishRun(t)
	result, err := f.run(true, false)
	if err != nil {
		t.Fatal(err)
	}
	f.require(result, DeployRekeyMade, DeployRekeyDeclined, "a b", "a")
	if result, err = f.run(false, true); err != nil {
		t.Fatal(err)
	}
	f.require(result, DeployRekeyDone, DeployRekeyDeclined, "b", "a")
	if result, err = f.run(true); err != nil {
		t.Fatal(err)
	}
	f.require(result, DeployRekeyDone, DeployRekeyMade, "b", "a", "b")
}

func TestFinishWaitsUntilAllIsInPlace(t *testing.T) {
	for name, breaks := range map[string]func(*finishRun){
		"a key is gone": func(f *finishRun) { f.vault.DeleteKey(f.guard["a"]) },
		"a policy is not the file's": func(f *finishRun) {
			f.vault.SetPolicy(f.guard["b"], `{"schema": "aplane.policy.v1"}`)
		},
		"a change is open": func(f *finishRun) {
			f.vault.AddChange(signerapi.Change{ID: "c9", State: signerapi.ChangeStatePending, Kind: signerapi.ChangeKindPolicies})
		},
		"the node is locked": func(f *finishRun) { f.vault.SetLocked(true) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFinishRun(t)
			breaks(f)
			result, err := f.run(true, true)
			if !errors.Is(err, ErrNotInPlace) || result.Status.Next == nil || f.asked != nil || f.reviewed != nil || f.chain.Rekeyed() != nil {
				t.Fatalf("finish = %v, asked %q, next %+v, ops %+v", err, f.asked, result.Status.Next, result.Status.Plan.Ops)
			}
		})
	}
}

// Finish uses apshell's own connection and network, and says what to type when
// they are not the file's.
func TestFinishNeedsTheFilesSignerAndNetwork(t *testing.T) {
	for name, test := range map[string]struct {
		change func(*finishRun)
		is     error
		says   string
	}{
		"simulating":      {func(f *finishRun) { f.app.eng.SetSimulate(true) }, ErrFinishSimulated, "turn it off"},
		"not connected":   {func(f *finishRun) { f.app.eng.Disconnect() }, ErrFinishElsewhere, `Type "connect"`},
		"another signer":  {func(f *finishRun) { f.app.eng.Connection.ConnectionTarget = "other (ssh:1)" }, ErrFinishElsewhere, `Type "disconnect" and "connect"`},
		"another network": {func(f *finishRun) { f.app.eng.Network = "testnet" }, ErrFinishElsewhere, `Type "network mainnet"`},
		"another chain": {func(f *finishRun) {
			f.app.eng.AlgodClient = fakenode.New(noderole.RoleSigner).Chain(f.t, "testnet").Client
		}, ErrFinishElsewhere, "serves the chain " + config.AlgorandTestnetGenesisHash},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFinishRun(t)
			test.change(f)
			_, err := f.run(true, true)
			if !errors.Is(err, test.is) || !strings.Contains(err.Error(), test.says) || f.asked != nil || f.chain.Rekeyed() != nil {
				t.Fatalf("finish = %v, asked %q", err, f.asked)
			}
		})
	}
}

// An account that can't pay, or whose balance can't be read, is said to be so
// and left. The others are offered still.
func TestFinishReadsWhatEachAccountHolds(t *testing.T) {
	f := newFinishRun(t)
	f.chain.Balances[f.address["a"]] = fakenode.ChainMinBalance + 999
	result, err := f.run(true)
	if err != nil {
		t.Fatal(err)
	}
	f.require(result, DeployRekeyUnfunded, DeployRekeyMade, "b", "b")
	if a := result.Rekeys[0]; a.Balance != fakenode.ChainMinBalance+999 || a.Send < 1 {
		t.Fatalf("a = %+v", a)
	}
	// Exactly the fee above the minimum is enough.
	f.chain.Balances[f.address["a"]]++
	if result, err = f.run(false); err != nil {
		t.Fatal(err)
	}
	f.require(result, DeployRekeyDeclined, DeployRekeyDone, "a", "b")
	delete(f.chain.Balances, f.address["a"])
	if result, err = f.run(); err != nil {
		t.Fatal(err)
	}
	f.require(result, DeployRekeyLeft, DeployRekeyDone, "", "b")
	if !strings.Contains(result.Rekeys[0].Detail, "could not be read") {
		t.Fatalf("a = %+v", result.Rekeys[0])
	}
}

// Finish leaves an account that answers to anything but its own key.
func TestFinishLeavesOtherAuthorizers(t *testing.T) {
	f := newFinishRun(t)
	f.vault.Rekey("mainnet", f.address["a"], coldAddress)
	f.vault.Rekey("mainnet", f.address["b"], strangeAddress)
	result, err := f.run(true, true)
	if err != nil {
		t.Fatal(err)
	}
	f.require(result, DeployRekeyDone, DeployRekeyLeft, "")
	if !strings.Contains(result.Rekeys[1].Detail, strangeAddress) {
		t.Fatalf("b = %+v", result.Rekeys[1])
	}
}

// apshell's algod may be ahead of the signer's, and no rekey is asked about that
// it shows made, or whose account it shows moved.
func TestFinishBelievesItsOwnAlgodToo(t *testing.T) {
	f := newFinishRun(t)
	read := false
	f.vault.OnRead(func(path string) {
		read = read || path == "/accounts/authorizers"
		if read && path == "/keys" {
			f.vault.Rekey("mainnet", f.address["a"], f.guard["a"])
			f.vault.Rekey("mainnet", f.address["b"], strangeAddress)
		}
	})
	result, err := f.run(true, true)
	if err != nil {
		t.Fatal(err)
	}
	f.require(result, DeployRekeyDone, DeployRekeyLeft, "")
}

// What a person agreed to is checked again just before it is signed.
func TestFinishChecksAgainAfterTheAnswer(t *testing.T) {
	for name, change := range map[string]func(*finishRun){
		"the account moved":    func(f *finishRun) { f.vault.Rekey("mainnet", f.address["a"], strangeAddress) },
		"the guard was lost":   func(f *finishRun) { f.vault.DeleteKey(f.guard["a"]) },
		"the account was lost": func(f *finishRun) { f.vault.DeleteKey(f.address["a"]) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFinishRun(t)
			f.onAsk = func() { change(f) }
			result, err := f.run(true, true)
			if !errors.Is(err, ErrRekeyChanged) {
				t.Fatalf("finish = %v", err)
			}
			f.require(result, DeployRekeyFailed, DeployRekeyReady, "a")
		})
	}
}

// The target is the guard's address: an alias with an account's or a guard's
// address for its name changes nothing.
func TestFinishTargetsTheGuardWhateverTheAliases(t *testing.T) {
	f := newFinishRun(t)
	f.app.eng.AliasCache.Aliases = map[string]string{f.guard["a"]: strangeAddress, "a-guard": strangeAddress, "vault.a-guard": strangeAddress}
	if _, err := f.run(true); err != nil {
		t.Fatal(err)
	}
	auth, err := f.app.eng.RefreshAuthAddressWithContext(t.Context(), f.address["a"])
	if err != nil || auth != f.guard["a"] {
		t.Fatalf("a answers to %s, %v, want %s", auth, err, f.guard["a"])
	}
}

// Finish stops at the first rekey it can't confirm, and says whether that one
// may still take effect. The next run reads the chain first.
func TestFinishStopsAtTheFirstNotConfirmed(t *testing.T) {
	t.Run("refused by the signer", func(t *testing.T) {
		f := newFinishRun(t)
		f.vault.Inject("POST /sign", fakenode.Fault{Times: 1, Status: http.StatusForbidden, Code: signerapi.ErrCodeForbidden})
		result, err := f.run(true, true)
		if err == nil {
			t.Fatal("no error")
		}
		f.require(result, DeployRekeyFailed, DeployRekeyReady, "a")
	})
	t.Run("no block takes it", func(t *testing.T) {
		f := newFinishRun(t)
		f.chain.Unconfirmed = true
		result, err := f.run(true, true)
		if err == nil {
			t.Fatal("no error")
		}
		f.require(result, DeployRekeyUnconfirmed, DeployRekeyReady, "a", "a")
	})
	t.Run("the answer is lost", func(t *testing.T) {
		f := newFinishRun(t)
		f.chain.SetLost(true)
		result, err := f.run(true, true)
		if err == nil {
			t.Fatal("no error")
		}
		f.require(result, DeployRekeyUnconfirmed, DeployRekeyReady, "a", "a")
		f.chain.SetLost(false)
		if result, err = f.run(true); err != nil {
			t.Fatal(err)
		}
		f.require(result, DeployRekeyDone, DeployRekeyMade, "b", "a", "b")
	})
	t.Run("interrupted", func(t *testing.T) {
		f := newFinishRun(t)
		ctx, cancel := context.WithCancel(t.Context())
		result, err := f.app.FinishDeployment(ctx, FinishDeploymentRequest{
			Path: f.path, Review: func(FinishDeploymentResult) {}, Made: func(*RekeyCommandResult) { t.Error("made") },
			Agree: func(DeployRekey) bool { cancel(); return true },
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("finish = %v", err)
		}
		f.require(result, DeployRekeyFailed, DeployRekeyReady, "")
	})
}
