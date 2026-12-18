// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package genstore

import (
	"fmt"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// maxLineageWalk bounds FindOperation's walk back from the current
// generation.
const maxLineageWalk = 1024

// OperationSearch is what FindOperation learned.
type OperationSearch struct {
	// GenerationID is the generation minted under the operation ID, when the
	// walk found it.
	GenerationID string
	// ReachedBase reports that the walk reached the base generation without
	// finding the operation.
	ReachedBase bool
}

// FindOperation looks for the generation operation minted under
// operationID in the lineage of the authenticated current generation; both
// must match, since some operations take their IDs from their callers. It
// walks back through
// each manifest's parent until it reaches base. Every generation minted
// takes the then-current one as its parent, so a generation minted after
// base became current is in the lineage of every later current generation.
// The current generation's selection is authenticated; each prior counts
// only when its seal verifies, under the current term or the root's
// historical anchor for it. A prior that is missing or does not verify ends
// the walk with neither result: the lineage cannot tell. An error means the
// current generation could not be read.
func FindOperation(paths storepaths.Paths, kr *crypto.Keyring, operation, operationID, base string) (OperationSearch, error) {
	if operation == "" || operationID == "" || base == "" {
		return OperationSearch{}, fmt.Errorf("find operation: the operation, its ID and the base generation are required")
	}
	current, err := ResolveStoreRootWithKeyring(paths, kr)
	if err != nil {
		return OperationSearch{}, fmt.Errorf("find operation: %w", err)
	}
	manifest, err := ReadManifest(current)
	if err != nil {
		return OperationSearch{}, fmt.Errorf("find operation: %w", err)
	}
	for range maxLineageWalk {
		switch {
		case manifest.Operation == operation && manifest.OperationID == operationID:
			return OperationSearch{GenerationID: manifest.GenerationID}, nil
		case manifest.GenerationID == base:
			return OperationSearch{ReachedBase: true}, nil
		case manifest.ParentID == "":
			return OperationSearch{}, nil
		}
		if manifest = verifiedPrior(paths, kr, manifest.ParentID); manifest == nil {
			return OperationSearch{}, nil
		}
	}
	return OperationSearch{}, nil
}

// verifiedPrior returns the manifest of sealed prior id when its seal
// verifies, and nil otherwise.
func verifiedPrior(paths storepaths.Paths, kr *crypto.Keyring, id string) *Manifest {
	if storepaths.ValidateGenerationID(id) != nil {
		return nil
	}
	gen := paths.GenerationPaths(id)
	sealBytes, _, err := fsutil.ReadRegularFile(gen.SealPath())
	if err != nil {
		return nil
	}
	manifestBytes, _, err := fsutil.ReadRegularFile(gen.ManifestPath())
	if err != nil {
		return nil
	}
	if anchor, ok := kr.HistoricalGenerationAnchor(id); ok {
		_, err = ParseAnchoredSealBytes(gen, anchor, sealBytes, manifestBytes, kr)
	} else {
		_, err = ParseSealBytes(gen, sealBytes, manifestBytes, kr)
	}
	if err != nil {
		return nil
	}
	manifest, err := ParseManifestBytes(gen, manifestBytes)
	if err != nil {
		return nil
	}
	return manifest
}
