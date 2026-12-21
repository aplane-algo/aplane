// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package composeddsa

import (
	"encoding/hex"
	"fmt"
	"strings"

	cosignermessage "github.com/aplane-algo/aplane/internal/cosigner/message"
	"github.com/aplane-algo/aplane/internal/groupauth"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	"github.com/aplane-algo/aplane/internal/txeffects"
)

const (
	hostRekeyLabel     = "__aplane_bounded1_rekey"
	hostSpendLabel     = "__aplane_bounded1_spend"
	boundedLayer3Label = "__aplane_bounded1_layer3"
	hostAcceptLabel    = "__aplane_bounded1_accept"
	boundedPayLabel    = "__aplane_bounded1_effect_pay"
	boundedAxferLabel  = "__aplane_bounded1_effect_axfer"
	boundedOptInLabel  = "__aplane_bounded1_effect_asset_opt_in"
	// boundedKeyregLabel is bounded3's key registration, which accepts there:
	// it never reaches Layer 3 or author TEAL.
	boundedKeyregLabel = "__aplane_bounded1_effect_keyreg"

	hostRekeyListCombineLabel = "__aplane_bounded1_rekey_list_combine"
	hostRekeyListOrderedLabel = "__aplane_bounded1_rekey_list_ordered"
	// merkleCombineLabel is the Merkle allowlist's proof fold, which a listed
	// rekey shares when the program has one.
	merkleCombineLabel = "__aplane_bounded1_merkle_combine"
	merkleOrderedLabel = "__aplane_bounded1_merkle_ordered"

	// hostCosignerLabel is the cosigner check, one subroutine every path the
	// cosigner signs calls, so its key compiles once.
	hostCosignerLabel = "__aplane_bounded1_cosigner"
	// The cosigner check's scan of earlier transactions, its end, and the
	// follower's outcome.
	hostCosignerScanLabel     = "__aplane_cosigner_scan"
	hostCosignerScannedLabel  = "__aplane_cosigner_scanned"
	hostCosignerFollowerLabel = "__aplane_cosigner_follower"
	// The leader's message subroutine, and its follower mask loop and end.
	hostCosignerMessageLabel  = "__aplane_cosigner_msg"
	hostCosignerMaskLoopLabel = "__aplane_cosigner_mask_loop"
	hostCosignerMaskDoneLabel = "__aplane_cosigner_mask_done"
	// hostCosignedRekeyLabel is plus cosigned's cosigned branch, taken when
	// the list proof slot is empty.
	hostCosignedRekeyLabel = "__aplane_bounded1_cosigned_rekey"
)

func (c *ComposedDSA) renderHostPrelude(publicKey []byte, params map[string]string, profile *HostProfile) (string, error) {
	metadata, err := c.hostMetadataBase()
	if err != nil {
		return "", err
	}
	// The render-time guard for contradictions such as a cosigner beside a
	// spending-key rekey.
	if _, err := validatedHostProfile(profile, metadata); err != nil {
		return "", err
	}

	var b strings.Builder
	// Every bounded contract checks the same danger predicates; the plain host
	// reads them as bounded2 lists them.
	manifest, err := txeffects.BoundedManifest(hostmeta.Bounded2Contract)
	if err != nil {
		return "", err
	}
	keyreg := profile.Contract == hostmeta.Bounded3Contract
	if profile.Bounds == nil {
		// A plain host has no envelope: no fee ceiling and no transaction-type
		// list. A transaction that doesn't rekey goes straight to the spend path,
		// where the cosigner signs it when required_on includes spend.
		b.WriteString("// === plain host: rekey dispatch ===\n")
		b.WriteString("txn RekeyTo\nglobal ZeroAddress\n!=\n")
		b.WriteString("bnz " + hostRekeyLabel + "\n")
		b.WriteString("b " + hostSpendLabel + "\n\n")
	} else {
		b.WriteString("// === bounded transaction envelope ===\n")
		writeFeeGate(&b, profile.Contract, profile.Bounds)

		b.WriteString("txn RekeyTo\nglobal ZeroAddress\n!=\n")
		b.WriteString("bnz " + hostRekeyLabel + "\n\n")

		for _, predicate := range manifest.Predicates {
			if predicate.Effect == txeffects.EffectRekey {
				continue
			}
			writeZeroAddressAssertion(&b, predicate.Field)
		}
		b.WriteString("\n")

		b.WriteString("txn TypeEnum\npushint 1\n==\nbnz " + boundedPayLabel + "\n")
		b.WriteString("txn TypeEnum\npushint 4\n==\nbnz " + boundedAxferLabel + "\n")
		if keyreg {
			b.WriteString("txn TypeEnum\npushint 2\n==\nbnz " + boundedKeyregLabel + "\n")
		}
		b.WriteString("err\n\n")

		b.WriteString(boundedPayLabel + ":\n")
		writeSpendEffectDecision(&b, profileAllowsSpendEffect(profile, txeffects.SpendEffectPay))

		b.WriteString(boundedAxferLabel + ":\n")
		b.WriteString("txn AssetAmount\npushint 0\n==\n")
		b.WriteString("txn AssetReceiver\ntxn Sender\n==\n&&\n")
		b.WriteString("bnz " + boundedOptInLabel + "\n")
		writeSpendEffectDecision(&b, profileAllowsSpendEffect(profile, txeffects.SpendEffectAxfer))

		b.WriteString(boundedOptInLabel + ":\n")
		writeSpendEffectDecision(&b, profileAllowsSpendEffect(profile, txeffects.SpendEffectAssetOptIn))

		if keyreg {
			// Every bounded3 account takes key registrations. The protocol holds
			// the participation fields together, and they are left free so the
			// account can rotate its participation keys; nonparticipation is
			// permanent, so it is refused. The cosigner signs a key registration
			// as it signs any spend.
			b.WriteString(boundedKeyregLabel + ":\n")
			b.WriteString("txn Nonparticipation\n!\nassert\n")
			if profile.Cosigner != nil && profile.Cosigner.RequiresPath(hostmeta.PathSpend) {
				b.WriteString("callsub " + hostCosignerLabel + "\n")
			}
			b.WriteString("b " + hostAcceptLabel + "\n\n")
		}
	}

	// No host rule gates a rekey: the rekey path ends here, before the spend
	// path's Layer 3 and cosigner checks.
	b.WriteString(hostRekeyLabel + ":\n")
	writePureRekey := func() {
		b.WriteString("txn TypeEnum\npushint 1\n==\nassert\n")
		b.WriteString("txn Amount\npushint 0\n==\nassert\n")
		b.WriteString("txn Receiver\ntxn Sender\n==\nassert\n")
		b.WriteString("txn RekeyTo\nglobal ZeroAddress\n!=\nassert\n")
		for _, predicate := range manifest.Predicates {
			if predicate.Effect == txeffects.EffectRekey {
				continue
			}
			writeZeroAddressAssertion(&b, predicate.Field)
		}
	}
	cosignedRekey := profile.Rekey == hostmeta.RekeySpendingKey && profile.Cosigner != nil
	switch {
	case profile.RekeyList != nil && profile.Rekey == hostmeta.RekeySpendingKey:
		// Plus cosigned: a non-empty proof commits the rekey to the listed
		// branch, which never falls through; an empty one takes the cosigner.
		// The proof slot precedes the cosigner slot (the layout's source order),
		// so it is present on a cosigned rekey even with trailing slots trimmed.
		root, err := rekeyListRoot(params)
		if err != nil {
			return "", err
		}
		proofIndex := c.rekeyListProofIndex(metadata)
		writePureRekey()
		b.WriteString(fmt.Sprintf("arg %d\nlen\nbz %s\n", proofIndex, hostCosignedRekeyLabel))
		renderListedRekey(&b, proofIndex, root, c.sharesMerkleCombine())
		b.WriteString(hostCosignedRekeyLabel + ":\n")
		b.WriteString("callsub " + hostCosignerLabel + "\n")
		b.WriteString("b " + hostAcceptLabel + "\n\n")
	case profile.RekeyList != nil:
		// Only these addresses: a pure rekey to a listed target, nothing else.
		// The cosigner, if any, is not asked.
		root, err := rekeyListRoot(params)
		if err != nil {
			return "", err
		}
		writePureRekey()
		renderListedRekey(&b, c.rekeyListProofIndex(metadata), root, c.sharesMerkleCombine())
	case cosignedRekey:
		writePureRekey()
		b.WriteString("callsub " + hostCosignerLabel + "\n")
		b.WriteString("b " + hostAcceptLabel + "\n\n")
	case profile.Rekey == hostmeta.RekeySpendingKey:
		writePureRekey()
		b.WriteString("b " + hostAcceptLabel + "\n\n")
	default:
		b.WriteString("err\n\n")
	}

	// Every branch above ends in a jump or err, so nothing falls into the
	// subroutine.
	if profile.Cosigner != nil {
		cosignerTEAL, err := c.renderCosignerAuthorization(publicKey, params, metadata)
		if err != nil {
			return "", err
		}
		b.WriteString(hostCosignerLabel + ":\n")
		b.WriteString(cosignerTEAL)
		b.WriteString("\n")
	}

	b.WriteString(hostSpendLabel + ":\n")
	if profile.Cosigner != nil && profile.Cosigner.RequiresPath(hostmeta.PathSpend) {
		b.WriteString("callsub " + hostCosignerLabel + "\n")
		b.WriteString("b " + boundedLayer3Label + "\n\n")
		b.WriteString(boundedLayer3Label + ":\n")
	}
	return b.String(), nil
}

func (c *ComposedDSA) renderCosignerAuthorization(publicKey []byte, params map[string]string, metadata *hostmeta.Metadata) (string, error) {
	if metadata == nil || metadata.Cosigner == nil {
		return "", fmt.Errorf("cosigner metadata is required")
	}
	cosignerPublicKey, err := c.validatedCosignerPublicKey(publicKey, params)
	if err != nil {
		return "", err
	}
	cosignerArgIndex := -1
	for _, slot := range metadata.ArgumentLayout {
		if slot.Source == hostmeta.ArgSourceCosigner {
			cosignerArgIndex = slot.Index
			break
		}
	}
	if cosignerArgIndex < 0 {
		return "", fmt.Errorf("cosigner argument slot is missing")
	}
	construction, ok := sigconstruction.ForWitnessKeyType(metadata.Cosigner.ComponentKeyType)
	if !ok {
		return "", fmt.Errorf("cosigner key type %q has no signature construction", metadata.Cosigner.ComponentKeyType)
	}
	verify, err := construction.VerifyTEAL(cosignerPublicKey, "callsub "+hostCosignerMessageLabel, cosignerArgIndex)
	if err != nil {
		return "", err
	}
	// A follower relies on the account's first transaction in the group,
	// which ran this program on the same authorizer: no earlier transaction
	// from the sender rekeys or closes. That first transaction is a spend,
	// since rekeys and close-outs come last, so it checked the signature
	// only when spends need the cosigner.
	follower := "err\n"
	if metadata.Cosigner.RequiresPath(hostmeta.PathSpend) {
		follower = "retsub\n"
	}
	// The message binds the leader's transaction ID and its follower mask
	// (internal/cosigner/message). Only the sender's first transaction in the
	// group, or an ungrouped one, reaches it, so "txn TxID" is the leader's.
	// A group of more than groupauth.MaxGroupSize is refused, as by a
	// group-signing base's leader, so the mask fits a uint64 whatever consensus
	// allows. The
	// mask loop walks down from the last position to the one after the
	// leader, shifting the mask left and adding a bit for each transaction
	// from the sender, then shifts it to the positions. Every outcome of the
	// follower above ends in retsub or err, so nothing falls into it.
	messageTEAL := fmt.Sprintf(`// the leader's message: stack prefix, mask, index
%[1]s:
pushbytes 0x%[4]s%02[5]x
txn TxID
concat
pushint 0
global GroupSize
dup
pushint %[6]d
<=
assert
%[2]s:
pushint 1
-
dup
txn GroupIndex
>
bz %[3]s
swap
pushint 1
shl
swap
dup
gtxns Sender
txn Sender
==
bz %[2]s
swap
pushint 1
+
swap
b %[2]s
%[3]s:
pop
txn GroupIndex
pushint 1
+
shl
itob
concat
sha512_256
retsub
`, hostCosignerMessageLabel, hostCosignerMaskLoopLabel, hostCosignerMaskDoneLabel,
		hex.EncodeToString([]byte(cosignermessage.DomainTagV1)), cosignermessage.RoleCosigner, groupauth.MaxGroupSize)
	return fmt.Sprintf(`// the cosigner's approval of the sender's transactions in this group: the
// first checks the signature, and a later one relies on it
pushint 0
txn GroupIndex
%[1]s:
dup
bz %[2]s
pushint 1
-
dup
gtxns Sender
txn Sender
==
bz %[1]s
dup
gtxns RekeyTo
global ZeroAddress
==
assert
dup
gtxns CloseRemainderTo
global ZeroAddress
==
assert
swap
pop
pushint 1
swap
b %[1]s
%[2]s:
pop
bnz %[3]s
// the first: the cosigner's signature over the message
arg %[4]d
len
pushint 0
>
assert
arg %[4]d
len
pushint %[5]d
<=
assert
%[6]sassert
retsub
%[3]s:
%[7]s%[8]s`, hostCosignerScanLabel, hostCosignerScannedLabel, hostCosignerFollowerLabel,
		cosignerArgIndex, metadata.Cosigner.SignatureMaxSize, verify, follower, messageTEAL), nil
}

// writeFeeGate renders the envelope's fee check, before the RekeyTo dispatch
// (O11). bounded2 has its one ceiling. bounded3 has one of four forms, one for
// each combination of its optional ceilings: none, the transfer ceiling on
// every transaction but a key registration, the keyreg ceiling on a key
// registration alone, or both, choosing the ceiling by type.
func writeFeeGate(b *strings.Builder, contract string, bounds *ProfileBounds) {
	maxFee, keyregMaxFee := bounds.MaxFee, bounds.KeyregMaxFee
	switch {
	case contract != hostmeta.Bounded3Contract:
		fmt.Fprintf(b, "txn Fee\npushint %d\n<=\nassert\n\n", *maxFee)
	case maxFee != nil && keyregMaxFee != nil:
		fmt.Fprintf(b, "txn Fee\npushint %d\npushint %d\ntxn TypeEnum\npushint 2\n==\nselect\n<=\nassert\n\n", *maxFee, *keyregMaxFee)
	case maxFee != nil:
		fmt.Fprintf(b, "txn TypeEnum\npushint 2\n==\ntxn Fee\npushint %d\n<=\n||\nassert\n\n", *maxFee)
	case keyregMaxFee != nil:
		fmt.Fprintf(b, "txn TypeEnum\npushint 2\n!=\ntxn Fee\npushint %d\n<=\n||\nassert\n\n", *keyregMaxFee)
	}
}

func writeSpendEffectDecision(b *strings.Builder, allowed bool) {
	if allowed {
		b.WriteString("b " + hostSpendLabel + "\n\n")
		return
	}
	b.WriteString("err\n\n")
}

func writeZeroAddressAssertion(b *strings.Builder, field txeffects.TxField) {
	b.WriteString("txn " + string(field) + "\n")
	b.WriteString("global ZeroAddress\n==\nassert\n")
}

func renderHostAccept() string {
	return "\nb " + hostAcceptLabel + "\n\n" + hostAcceptLabel + ":\npushint 1\nreturn\n"
}

// rekeyListProofIndex is the list proof's argument slot.
func (c *ComposedDSA) rekeyListProofIndex(metadata *hostmeta.Metadata) int {
	for _, slot := range metadata.ArgumentLayout {
		if slot.Source == hostmeta.ArgSourceDerived && slot.Name == rekeyListProofSlot {
			return slot.Index
		}
	}
	return -1
}
