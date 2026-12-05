// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"context"
	"encoding/hex"
	"maps"
	"strings"
	"testing"
	"time"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"

	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/crypto/leansphincs"
	"github.com/aplane-algo/aplane/internal/groupauth"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/policy"
	signerapproval "github.com/aplane-algo/aplane/internal/signerapp/approval"
	coresigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txnutil"
	leanfamily "github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
	leanv2 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v2"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// groupGates counts what a request reached: the policy, the operator's
// prompt, the approval's printout, and key use, which it refuses so nothing
// is signed.
type groupGates struct {
	policies, prompts, keyUses int
	printed                    strings.Builder
}

func (g *groupGates) configure(t *testing.T, svc *Service) {
	t.Helper()
	svc.Approval = &ApprovalService{
		Console:   &stringConsole{&g.printed},
		HasClient: func() bool { return true },
		RequestSigningApprovalPrompt: promptFromContextDecision(func(context.Context, string, string, string, string, uint64, uint64, []signerapproval.Violation, time.Duration) (bool, error) {
			g.prompts++
			return true, nil
		}),
	}
	svc.Executor = &Executor{}
	svc.GenerateTxnDescriptionFromTxn = describeAs("txn")
	svc.IsUnlocked = func() bool { return true }
	resolve := fixedPolicy(shippedSignerPolicyWithRekeys(t, policy.RekeysAllow))
	svc.PolicyFor = func(selector string) *policy.Config {
		g.policies++
		return resolve(selector)
	}
	svc.KeyUse = func(ctx context.Context) (context.Context, func()) {
		g.keyUses++
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		return canceled, func() {}
	}
}

func (g *groupGates) untouched(t *testing.T) {
	t.Helper()
	if g.policies != 0 || g.prompts != 0 || g.printed.Len() != 0 || g.keyUses != 0 {
		t.Fatalf("policies %d, prompts %d, printed %q, key uses %d; want a refusal before every gate", g.policies, g.prompts, g.printed.String(), g.keyUses)
	}
}

func leanGroupProfile(programBytes uint64) *lsigresource.Profile {
	return &lsigresource.Profile{
		ProgramBytes: programBytes,
		Default:      &lsigresource.PathProfile{ArgumentBytes: leansphincs.SignatureSize, MaxOpcodeCost: leanv2.MaxOpcodeCost},
		Follower:     &lsigresource.PathProfile{MaxOpcodeCost: leanv2.FollowerOpcodeCost},
	}
}

// groupGateService is a /sign service over the real planner holding the
// group-signing key, sized by profile, and an ordinary key, with every gate
// counted.
func groupGateService(t *testing.T, profile *lsigresource.Profile) (*Service, *groupGates) {
	t.Helper()
	snapshot := groupSnapshot(t)
	svc := &Service{Planner: NewPlanner(stubPlannerDeps{
		keyTypes: snapshot.KeyTypes,
		keyMetadata: map[string]PlannerKeyMetadata{
			groupKeyAddress.String(): {Category: keys.CategoryDSALsig, BaseKeyType: leanfamily.KeyTypeV2, LogicSigResources: profile, ValidRekeyTarget: true},
			ordinaryKey:              {Category: keys.CategoryEd25519, ValidRekeyTarget: true},
		},
	}, PlannerOptions{GenesisHashResolver: apconfig.DefaultGenesisHashNetworkResolver()})}
	gates := &groupGates{}
	gates.configure(t, svc)
	return svc, gates
}

func groupPaymentHex(t *testing.T, sender types.Address, note byte) string {
	t.Helper()
	txn := testnetPaymentTransaction(t, sender.String(), types.Address{3}.String(), 1)
	txn.Fee = 1_000
	txn.Note = []byte{note}
	return txnutil.EncodeWithPrefixHex(txn)
}

// SI8 end to end on /sign: a group that breaks a group-signing key's
// same-sender rule is refused while it is planned, so neither policy, review,
// approval nor key use sees it. The same group signed whole by the key goes on
// through them.
func TestBrokenSameSenderGroupIsRefusedBeforeAnyGate(t *testing.T) {
	key := groupKeyAddress.String()
	for name, tc := range map[string]struct {
		second, want string
	}{
		"the account's second transaction under another key": {ordinaryKey, "names authorizer"},
		"both under the account's key":                       {key, ""},
	} {
		t.Run(name, func(t *testing.T) {
			svc, gates := groupGateService(t, leanGroupProfile(1_014))
			req := signerapi.GroupSignRequest{Requests: []signerapi.SignRequest{
				{AuthAddress: key, TxnBytesHex: groupPaymentHex(t, groupKeyAddress, 0)},
				{AuthAddress: tc.second, TxnBytesHex: groupPaymentHex(t, groupKeyAddress, 1)},
			}}
			_, err := svc.SignGroupWithContext(context.Background(), req, nil)
			if tc.want != "" {
				if err == nil || err.Kind != ErrorBadRequest || !strings.Contains(err.Message, tc.want) {
					t.Fatalf("err = %v, want a bad request naming %q", err, tc.want)
				}
				gates.untouched(t)
				return
			}
			if err == nil || err.Kind != ErrorLocked || gates.policies == 0 || gates.keyUses != 1 {
				t.Fatalf("err = %v, policies %d, key uses %d; want the group through the gates and approval", err, gates.policies, gates.keyUses)
			}
		})
	}
}

// SI8 end to end on the cosigned component path: the frozen group's check
// refuses a group-signing account's transaction sent as a foreign position,
// before the component's review and approval. The group is /plan's, its
// dummies declared, and the foreign position carries the sizing /plan gave
// it, so only the rule stops it short of the gates; with both of the
// account's transactions held, the same group reaches them.
func TestFrozenComponentRefusesABrokenSameSenderGroupBeforeAnyGate(t *testing.T) {
	groupSnapshot(t)
	for name, broken := range map[string]bool{"the account's second transaction foreign": true, "both held": false} {
		t.Run(name, func(t *testing.T) {
			service, authorizer, txn := frozenBoundedTestServiceWith(t, 4_500, map[string]string{groupKeyAddress.String(): leanfamily.KeyTypeV2})
			base := service.Planner.Snapshot
			service.Planner.Snapshot = func() PlannerRuntimeSnapshot {
				snapshot := base()
				snapshot.KeyMetadata = maps.Clone(snapshot.KeyMetadata)
				snapshot.KeyMetadata[groupKeyAddress.String()] = PlannerKeyMetadata{
					Category: keys.CategoryDSALsig, BaseKeyType: leanfamily.KeyTypeV2, ValidRekeyTarget: true, LogicSigResources: leanGroupProfile(1_014),
				}
				return snapshot
			}
			requests := []signerapi.SignRequest{{AuthAddress: authorizer, TxnBytesHex: txnutil.EncodeWithPrefixHex(txn)}}
			for i := range 2 {
				held := types.Transaction{
					Type:             types.PaymentTx,
					Header:           types.Header{Sender: groupKeyAddress, Fee: 1_000, FirstValid: 1, LastValid: 10, GenesisHash: txn.GenesisHash, Note: []byte{byte(i)}},
					PaymentTxnFields: types.PaymentTxnFields{Receiver: types.Address{3}},
				}
				requests = append(requests, signerapi.SignRequest{AuthAddress: groupKeyAddress.String(), TxnBytesHex: txnutil.EncodeWithPrefixHex(held)})
			}
			planned, planErr := service.Planner.PlanGroup(signerapi.GroupSignRequest{Requests: requests})
			if planErr != nil {
				t.Fatalf("PlanGroup() error = %v", planErr)
			}
			request := signerapi.ComponentRequest{
				Targets: []signerapi.ComponentTarget{{TargetIndex: 0, Kind: signerapi.ComponentTargetKindBase, AuthAddress: authorizer}},
			}
			for i, plannedTxn := range planned.AllTxns {
				request.GroupBytesHex = append(request.GroupBytesHex, txnutil.EncodeWithPrefixHex(plannedTxn))
				switch {
				case i == 0:
				case i == len(requests)-1 && broken:
					usage := planned.LsigUsages[i]
					request.ContextualPositions = append(request.ContextualPositions, signerapi.ComponentContextPosition{TargetIndex: i, LsigResources: &signerapi.LogicSigResourceUsage{
						ProgramBytes: usage.ProgramBytes, ArgumentBytes: usage.ArgumentBytes, MaxOpcodeCost: usage.MaxOpcodeCost,
					}})
				case i < len(requests):
					request.ContextualPositions = append(request.ContextualPositions, signerapi.ComponentContextPosition{TargetIndex: i, AuthAddress: groupKeyAddress.String()})
				default:
					request.DummyPositions = append(request.DummyPositions, signerapi.ComponentDummyPosition{TargetIndex: i})
				}
			}
			gates := &groupGates{}
			gates.configure(t, service)
			session := keystore.NewKeySession(freshKeyStore{func() *coresigning.KeyMaterial {
				key, _ := groupKey(t)
				return key
			}})
			session.InitializeSession()
			_, err := service.PrepareHostComponentWithContext(context.Background(), request, session)
			if broken {
				if err == nil || err.Kind != ErrorBadRequest || !strings.Contains(err.Message, "sign every transaction from it here") {
					t.Fatalf("PrepareHostComponentWithContext() error = %v, want the same-sender refusal", err)
				}
				gates.untouched(t)
				return
			}
			if gates.policies == 0 {
				t.Fatalf("PrepareHostComponentWithContext() error = %v, no policy consulted; want the frozen group through to the gates", err)
			}
		})
	}
}

// A slot whose key signs once per group but whose group plans to no group ID,
// here a lone transaction whose signature needs no dummies, is refused while
// it is planned, before every gate: the leader signs the group ID. A v2 key's
// signature never fits one transaction, so this guards a future key.
func TestUngroupedGroupSigningSlotIsRefusedBeforeAnyGate(t *testing.T) {
	small := &lsigresource.Profile{
		ProgramBytes: 500,
		Default:      &lsigresource.PathProfile{ArgumentBytes: 64, MaxOpcodeCost: 700},
		Follower:     &lsigresource.PathProfile{MaxOpcodeCost: 400},
	}
	svc, gates := groupGateService(t, small)
	key := groupKeyAddress.String()
	req := signerapi.GroupSignRequest{Requests: []signerapi.SignRequest{{AuthAddress: key, TxnBytesHex: groupPaymentHex(t, groupKeyAddress, 0)}}}
	_, err := svc.SignGroupWithContext(context.Background(), req, nil)
	if err == nil || err.Kind != ErrorBadRequest || !strings.Contains(err.Message, "has no group ID") {
		t.Fatalf("err = %v, want a bad request for the missing group ID", err)
	}
	gates.untouched(t)
}

// The frozen group's check refuses a group-signing target with no group ID,
// as planning does.
func TestFrozenComponentRefusesAnUngroupedGroupSigningTarget(t *testing.T) {
	groupSnapshot(t)
	service, authorizer, txn := frozenBoundedTestServiceWith(t, 1, map[string]string{types.Address{1}.String(): leanfamily.KeyTypeV2})
	_, _, err := service.ValidateFrozenComponentContext(signerapi.ComponentRequest{
		GroupBytesHex: []string{txnutil.EncodeWithPrefixHex(txn)},
		Targets:       []signerapi.ComponentTarget{{TargetIndex: 0, Kind: signerapi.ComponentTargetKindBase, AuthAddress: authorizer}},
	})
	if err == nil || err.Kind != ErrorBadRequest || !strings.Contains(err.Message, "has no group ID") {
		t.Fatalf("ValidateFrozenComponentContext() error = %v, want a bad request for the missing group ID", err)
	}
}

// The executor's backstop behind planning: a leader with no group ID is
// refused, and the refusal is audited as a failed signature.
func TestExecutorRefusesAnUngroupedLeader(t *testing.T) {
	groupSnapshot(t)
	keyMaterial, _ := groupKey(t)
	session := keystore.NewKeySession(cancelAfterGetKeyStore{key: keyMaterial})
	session.InitializeSession()
	audit := &testAuditLogger{}
	key := groupKeyAddress.String()
	txn := types.Transaction{Header: types.Header{Sender: groupKeyAddress}}
	_, _, err := (&Executor{AuditLog: audit}).signSingleTransaction(txn, key, key, nil, nil, groupLeader, session, context.Background())
	if err == nil || !strings.Contains(err.Message, groupauth.ErrUngrouped.Error()) {
		t.Fatalf("error = %v, want %q", err, groupauth.ErrUngrouped)
	}
	if len(audit.failed) != 1 || audit.failed[0].authAddress != key {
		t.Fatalf("failed signatures audited = %+v, want one for %s", audit.failed, key)
	}
}

// Two accounts on one group-signing key, the key's own and one rekeyed to it,
// each lead their own transactions: the executor signs each leader over its
// own sender's group message, gives each follower the bare program, and names
// the program's address as the authorizer of every transaction from a sender
// other than it, leader and follower. The key's address here is a stand-in,
// not the program's, so that is all four.
func TestTwoAccountsShareAGroupSigningKey(t *testing.T) {
	// Two signatures fit one group only beside a short program; the executor
	// attaches the stored bytecode without reading it.
	program := bytes.Repeat([]byte{0x0d}, 64)
	svc, _ := groupGateService(t, leanGroupProfile(uint64(len(program))))
	key := groupKeyAddress.String()
	senders := []types.Address{groupKeyAddress, rekeyedToGroup, groupKeyAddress, rekeyedToGroup}
	req := signerapi.GroupSignRequest{}
	for i, sender := range senders {
		req.Requests = append(req.Requests, signerapi.SignRequest{AuthAddress: key, TxnBytesHex: groupPaymentHex(t, sender, byte(i))})
	}
	plan, planErr := svc.Planner.PlanGroup(req)
	if planErr != nil {
		t.Fatalf("PlanGroup() error = %v", planErr)
	}
	want := map[int]groupRole{0: groupLeader, 1: groupLeader, 2: groupFollower, 3: groupFollower}
	if !maps.Equal(plan.GroupRoles, want) {
		t.Fatalf("roles = %v, want %v", plan.GroupRoles, want)
	}

	pk := func() *leansphincs.PublicKey {
		_, pk := groupKey(t)
		return pk
	}()
	session := keystore.NewKeySession(freshKeyStore{func() *coresigning.KeyMaterial {
		keyMaterial, _ := groupKey(t)
		keyMaterial.Bytecode = bytes.Clone(program)
		return keyMaterial
	}})
	session.InitializeSession()
	result, _, signErr := (&Executor{}).executeGroupSigning(context.Background(), plan, req, session)
	if signErr != nil {
		t.Fatalf("executeGroupSigning() error = %v", signErr)
	}
	for i, sender := range senders {
		raw, err := hex.DecodeString(result.SignedTxns[i])
		if err != nil {
			t.Fatal(err)
		}
		var signed types.SignedTxn
		if err := msgpack.Decode(raw, &signed); err != nil {
			t.Fatal(err)
		}
		if wantAuth := algocrypto.AddressFromProgram(program); signed.AuthAddr != wantAuth || !bytes.Equal(signed.Lsig.Logic, program) {
			t.Fatalf("transaction %d: authorizer %s, program %v; want authorizer %s and the key's program", i, signed.AuthAddr, bytes.Equal(signed.Lsig.Logic, program), algocrypto.AddressFromProgram(program))
		}
		if want[i] == groupFollower {
			if len(signed.Lsig.Args) != 0 {
				t.Fatalf("follower %d carries %d arguments", i, len(signed.Lsig.Args))
			}
			continue
		}
		message, err := groupauth.Message(plan.AllTxns[i].Group, sender)
		if err != nil {
			t.Fatal(err)
		}
		if err := leansphincs.Verify(pk, message[:], bytes.Join(signed.Lsig.Args, nil)); err != nil {
			t.Fatalf("leader %d's signature does not verify over its sender's group message: %v", i, err)
		}
	}
}
