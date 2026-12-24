// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

const (
	// maxNodeReads is how many times a node is read before it is reported
	// unsettled: a read whose keys changed meanwhile is repeated.
	maxNodeReads = 3
	// changesPageSize is the most changes a page of GET /changes holds.
	changesPageSize = 100
	// maxReceipts is the most receipts of ended changes a node keeps for one
	// client, beside its open ones.
	maxReceipts = 128
	// nodePatience is how long a node has to answer one plan, over all its
	// answers. Reading a node takes a few small answers; a comparison or an
	// asset lookup takes one each.
	nodePatience = 2 * time.Minute
	// stateRecovery is the /status state of a node that was unlocked and
	// could not load its store: it signs and writes nothing, as if locked.
	stateRecovery = "recovery"
)

// changeID is the text a change's ID may be: nothing that a shell or a URL
// reads as anything but a word.
var changeID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// nodeView is one consistent read of a node: everything the plan uses of
// it, read between two /status reads that agree on the keyset revision, and
// every policy document at one snapshot.
type nodeView struct {
	status    *signerapi.StatusResponse
	keyTypes  map[string]signerapi.KeyTypeInfo
	keys      []signerapi.KeyInfo
	cosigners []signerapi.CosignerReferenceInfo
	context   *signerapi.PolicyContextResponse
	// policyContext is the context rebuilt from its parts, nil when it did
	// not rebuild to the node's own digest or rules (contextSkew says why).
	policyContext *policycontext.Context
	contextSkew   string
	defaultDoc    *signerapi.PolicyDocumentResponse
	// keyDocs are the governing documents of the keys the plan asked for,
	// by selector.
	keyDocs map[string]*signerapi.PolicyDocumentResponse
	changes []signerapi.Change
}

// labelled returns the node's keys with label.
func (v *nodeView) labelled(label string) []signerapi.KeyInfo {
	var out []signerapi.KeyInfo
	for _, key := range v.keys {
		if key.Label == label {
			out = append(out, key)
		}
	}
	return out
}

// hasReference reports whether the node holds a cosigner reference, under
// any name, to the witness key witnessKeyID.
func (v *nodeView) hasReference(witnessKeyID string) bool {
	return slices.ContainsFunc(v.cosigners, func(c signerapi.CosignerReferenceInfo) bool { return c.ComponentKeyID == witnessKeyID })
}

// errNodeChanging ends a read whose keys or policy moved while it ran.
var errNodeChanging = errors.New("the node changed while it was read")

// readNode reads a node, repeating a read the node changed under, up to
// maxNodeReads times. governs picks the keys whose governing documents it
// reads.
func readNode(ctx context.Context, client *signerclient.Client, governs func(signerapi.KeyInfo) bool) (*nodeView, NodeStatusCode, error) {
	for range maxNodeReads {
		view, code, err := readNodeOnce(ctx, client, governs)
		if !errors.Is(err, errNodeChanging) {
			return view, code, err
		}
	}
	return nil, NodeUnsettled, fmt.Errorf("its keys or policy changed during each of %d reads", maxNodeReads)
}

func readNodeOnce(ctx context.Context, client *signerclient.Client, governs func(signerapi.KeyInfo) bool) (*nodeView, NodeStatusCode, error) {
	view := &nodeView{keyTypes: map[string]signerapi.KeyTypeInfo{}, keyDocs: map[string]*signerapi.PolicyDocumentResponse{}}
	status, err := client.GetStatusWithContext(ctx)
	if err != nil {
		return nil, nodeErrorCode(err), err
	}
	view.status = status
	// The first of the reads that "may deploy" is for: a locked node answers
	// it too, so its operator hears of both at once.
	cosigners, cosignersErr := client.Cosigners(ctx)
	switch {
	case nodeErrorCode(cosignersErr) == NodeDeployNotAllowed:
		return view, NodeDeployNotAllowed, cosignersErr
	case status.SignerLocked && status.State == stateRecovery:
		return view, NodeLocked, errors.New("the node is in recovery: its operator restores or reconciles its store")
	case status.SignerLocked:
		return view, NodeLocked, errors.New("the node is locked; its operator unlocks it")
	case cosignersErr != nil:
		return nil, nodeErrorCode(cosignersErr), cosignersErr
	}
	view.cosigners = cosigners.Cosigners
	keyTypes, err := client.GetKeyTypesWithContext(ctx)
	if err != nil {
		return nil, nodeErrorCode(err), err
	}
	for _, info := range keyTypes.KeyTypes {
		view.keyTypes[info.KeyType] = info
	}
	keys, err := client.GetKeysWithContext(ctx)
	switch {
	case err != nil:
		return nil, nodeErrorCode(err), err
	case keys.Locked:
		return view, NodeLocked, errors.New("the node is locked or in recovery; its operator unlocks or restores it")
	}
	if err := checkSelectors(status.NodeRole, keys.Keys); err != nil {
		return view, NodeUnavailable, err
	}
	view.keys = keys.Keys
	if err := view.readPolicy(ctx, client, governs); err != nil {
		return nil, nodeErrorCode(err), err
	}
	if view.changes, err = readChanges(ctx, client); err != nil {
		return nil, nodeErrorCode(err), err
	}
	closing, err := client.GetStatusWithContext(ctx)
	if err != nil {
		return nil, nodeErrorCode(err), err
	}
	if closing.KeysetRevision != status.KeysetRevision {
		return nil, NodeUnsettled, errNodeChanging
	}
	return view, NodeOK, nil
}

// checkSelectors refuses a key list that names a key by anything but a
// selector of the node's kind: an Algorand address on a signer, a Witness
// Key ID on a cosigner. The plan shows and compares selectors, and a later
// step writes them into other nodes' documents.
func checkSelectors(role string, keys []signerapi.KeyInfo) error {
	for _, key := range keys {
		if role == string(noderole.RoleCosigner) {
			if id, err := witness.NormalizeID(key.Address); err != nil || id != key.Address {
				return fmt.Errorf("the node lists a key as %q, which is not a Witness Key ID", key.Address)
			}
		} else if _, err := types.DecodeAddress(key.Address); err != nil {
			return fmt.Errorf("the node lists a key as %q, which is not an Algorand address", key.Address)
		}
	}
	return nil
}

// readPolicy reads the policy context and, at its snapshot, the node
// default and the governing document of each key governs picks. A snapshot
// the node moved from during the read is errNodeChanging.
func (v *nodeView) readPolicy(ctx context.Context, client *signerclient.Client, governs func(signerapi.KeyInfo) bool) error {
	var err error
	if v.context, err = client.PolicyContext(ctx); err != nil {
		return err
	}
	v.policyContext, v.contextSkew = rebuildContext(v.context)
	snapshot := v.context.SnapshotSHA256
	if v.defaultDoc, err = client.DefaultPolicy(ctx, snapshot); err != nil {
		return snapshotError(err)
	}
	for _, key := range v.keys {
		if !governs(key) {
			continue
		}
		doc, err := client.KeyPolicy(ctx, key.Address, snapshot)
		if err != nil {
			return snapshotError(err)
		}
		v.keyDocs[key.Address] = doc
	}
	return nil
}

// snapshotError is errNodeChanging for a read the node refused because its
// policy moved on.
func snapshotError(err error) error {
	var status *signerclient.HTTPStatusError
	if errors.As(err, &status) && status.Code == signerapi.ErrCodePolicySnapshotChanged {
		return errNodeChanging
	}
	return err
}

// readChanges reads every page of this client's changes: no more than a node
// holds for one client, each page moving on from the last.
func readChanges(ctx context.Context, client *signerclient.Client) ([]signerapi.Change, error) {
	var changes []signerapi.Change
	cursors := map[string]bool{}
	cursor := ""
	for {
		page, err := client.ListChanges(ctx, cursor, changesPageSize)
		if err != nil {
			return nil, err
		}
		changes = append(changes, page.Changes...)
		if err := checkChangeIDs(page.Changes); err != nil {
			return nil, err
		}
		switch {
		case len(changes) > maxOpenChanges+maxReceipts:
			return nil, fmt.Errorf("the node lists more changes than the %d it keeps for one client", maxOpenChanges+maxReceipts)
		case page.NextCursor == "":
			return changes, nil
		case len(page.Changes) == 0 || cursors[page.NextCursor]:
			return nil, errors.New("the node's list of changes does not advance")
		}
		cursor = page.NextCursor
		cursors[cursor] = true
	}
}

// checkChangeIDs refuses a change whose ID is none a node gives: it goes into
// the commands people are given.
func checkChangeIDs(changes []signerapi.Change) error {
	for _, c := range changes {
		if !changeID.MatchString(c.ID) {
			return fmt.Errorf("the node lists a change as %q, which is no change ID", c.ID)
		}
	}
	return nil
}

// rebuildContext rebuilds the node's policy context from its parts, as the
// local checks need it. A context that does not give the node's own digest,
// or that is under other admission rules than this build's, is not used:
// it says why instead.
func rebuildContext(view *signerapi.PolicyContextResponse) (*policycontext.Context, string) {
	if view.RulesVersion != policycontext.AdmissionRulesVersion {
		return nil, fmt.Sprintf("the node admits documents under rules version %d, this apshell under %d", view.RulesVersion, policycontext.AdmissionRulesVersion)
	}
	networks := make(map[string]asaset.GenesisHash, len(view.Networks))
	for _, n := range view.Networks {
		genesis, err := asaset.ParseGenesisHash(n.GenesisHash)
		if err != nil {
			return nil, fmt.Sprintf("network %q: %v", n.Network, err)
		}
		networks[n.Network] = genesis
	}
	assets := make([]asaset.Asset, 0, len(view.Assets))
	for _, a := range view.Assets {
		asset, err := policyAsset(a)
		if err != nil {
			return nil, err.Error()
		}
		assets = append(assets, asset)
	}
	ctx, err := contextOf(noderole.Role(view.NodeRole), networks, assets, view.RulesVersion)
	if err != nil {
		return nil, err.Error()
	}
	if ctx.SHA256() != view.ContextSHA256 {
		return nil, "the node's policy context does not rebuild to its context_sha256"
	}
	return ctx, ""
}

func policyAsset(a signerapi.PolicyAsset) (asaset.Asset, error) {
	genesis, err := asaset.ParseGenesisHash(a.GenesisHash)
	if err != nil {
		return asaset.Asset{}, fmt.Errorf("asset %d: %w", a.AssetID, err)
	}
	return asaset.Asset{
		Identity: asaset.Identity{Genesis: genesis, AssetID: a.AssetID},
		Name:     a.Name, UnitName: a.UnitName, Decimals: a.Decimals, Origin: asaset.Origin(a.Origin),
	}, nil
}

func contextOf(role noderole.Role, networks map[string]asaset.GenesisHash, assets []asaset.Asset, rulesVersion int) (*policycontext.Context, error) {
	table, err := asaset.NewTable(assets)
	if err != nil {
		return nil, err
	}
	return policycontext.FromParts(role, networks, table, rulesVersion)
}
