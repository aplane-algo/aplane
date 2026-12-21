// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package composeddsa

import (
	"fmt"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
)

// hostWorkflowSupport records which bounded workflows have been reviewed for a
// spending base under a contract. A listed base supports ordinary spending and
// spending-key rekey.
type hostWorkflowSupport struct {
	cosigner bool
}

type hostSupportKey struct {
	contract     string
	construction sigconstruction.ConstructionID
}

// hostSupportPolicy decides whether a new account may be created with a
// profile. It is keyed by construction rather than by base name, so a registered
// base with no construction has no support. It answers no structural question.
//
// It is admission only. Signing an existing account never reads it, so narrowing
// it can't strand a credential: the signer keeps its own table of the workflows it
// completes (internal/signerapp/signing/host_construction.go), and this policy
// must stay within that table.
var hostSupportPolicy = map[hostSupportKey]hostWorkflowSupport{
	{hostmeta.Bounded2Contract, sigconstruction.Falcon1024().ID()}: {cosigner: true},
	// Reviewed with the plain hosts' bounds (account overlays phase 6.5), as
	// plain1 was in phase 5: an Ed25519 spending key is classical, which the
	// review says.
	{hostmeta.Bounded2Contract, sigconstruction.Ed25519().ID()}: {cosigner: true},
	// A plain host may be cosigned on either base. Its Ed25519 spending key is
	// classical, which the review says.
	{hostmeta.PlainContract, sigconstruction.Falcon1024().ID()}: {cosigner: true},
	{hostmeta.PlainContract, sigconstruction.Ed25519().ID()}:    {cosigner: true},
	// The SLH-DSA-SHA2-128s plain host under both contracts. Its spending key is
	// required on every path, so neither cosigner type lowers an account below
	// SLH-DSA.
	{hostmeta.Bounded2Contract, sigconstruction.SLHDSASHA2128s().ID()}: {cosigner: true},
	{hostmeta.PlainContract, sigconstruction.SLHDSASHA2128s().ID()}:    {cosigner: true},
	// The leanSPHINCS (beta) plain host, as SLH-DSA-SHA2-128s.
	{hostmeta.Bounded2Contract, sigconstruction.LeanSPHINCSKeccakBeta1().ID()}: {cosigner: true},
	{hostmeta.PlainContract, sigconstruction.LeanSPHINCSKeccakBeta1().ID()}:    {cosigner: true},
	// bounded3 on every plain host's base, without a cosigner until the
	// cosigned clients and SDKs check a key registration's own ceiling.
	{hostmeta.Bounded3Contract, sigconstruction.Falcon1024().ID()}:             {},
	{hostmeta.Bounded3Contract, sigconstruction.Ed25519().ID()}:                {},
	{hostmeta.Bounded3Contract, sigconstruction.SLHDSASHA2128s().ID()}:         {},
	{hostmeta.Bounded3Contract, sigconstruction.LeanSPHINCSKeccakBeta1().ID()}: {},
}

// hostGenerationPolicy answers the support question for one composer.
type hostGenerationPolicy func(contract, baseKeyType string) (hostWorkflowSupport, bool)

func productionHostGenerationPolicy(contract, baseKeyType string) (hostWorkflowSupport, bool) {
	construction, ok := sigconstruction.ForBaseKeyType(baseKeyType)
	if !ok {
		return hostWorkflowSupport{}, false
	}
	support, ok := hostSupportPolicy[hostSupportKey{contract, construction.ID()}]
	return support, ok
}

// CheckGenerationSupport refuses a bounded program the current implementation
// could not operate, such as a cosigner on a base the cosigner workflow has not
// been reviewed for.
//
// This is an admission decision for new accounts, so it runs only from
// GenerateTEAL and a plain host's own admission checks, which run it before a
// request is reviewed. It must stay out of ValidateTemplateSpec,
// validateHostConfig and their shared metadata helpers: installed templates
// reach those on load, and an error there changes their fingerprint and makes
// the store fail validation.
func (c *ComposedDSA) CheckGenerationSupport() error {
	if c.host == nil {
		return nil
	}
	policy := c.generationPolicy
	if policy == nil {
		policy = productionHostGenerationPolicy
	}
	support, ok := policy(c.host.Contract, c.baseKeyType)
	if !ok {
		return fmt.Errorf("%s accounts cannot be generated on base key type %q", c.host.Contract, c.baseKeyType)
	}
	// The policy resolved the base by name, but the program verifies whatever the
	// ops render. A direct NewComposedDSA call bypasses RegisterBase, so check here
	// too that the two agree. Fixture composers carry their own policy and a base
	// name outside the catalog, so this only constrains production names.
	if err := baseConstructionAgrees(c.baseKeyType, c.ops); err != nil {
		return err
	}
	if c.host.Cosigner != nil && !support.cosigner {
		return fmt.Errorf("base key type %q does not support a cosigner under %s", c.baseKeyType, c.host.Contract)
	}
	return nil
}
