// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policycontext

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
)

// ExportFormat is the format of the context file an export writes beside the
// policy documents it exported.
const ExportFormat = "aplane.policy-node-context.v2"

// MaxExportBytes bounds a context file. Its asset table is bounded by the
// ASA set file (1 MiB of confirmations), its manifest by the node's document
// cap (8,192 keys and the default), and its source token bindings by
// MaxSourceTokenSelectors and MaxSourceTokenNames, so even at every limit a
// file is well under this: about 16 MiB, nearly all of it bindings.
const MaxExportBytes = 32 << 20

// MaxSourceTokenNames is the most tokens an export records for one
// selector: a selector's token file holds at most 8.
const MaxSourceTokenNames = 8

// MaxSourceTokenSelectors is the most selectors an export records tokens
// for: a cosigner holds at most 8,192 keys (keys.MaxCosignerCredentials),
// each a selector, and the node default is one more.
const MaxSourceTokenSelectors = 8192 + 1

// Export is a node's policy context as exported with its documents: when it
// was taken, the context, and the baseline, the documents the node held then.
// Editing the exported documents does not change the baseline; it is what an
// apply compares the edited documents against.
type Export struct {
	ExportedAt time.Time
	Context    *Context
	Baseline   Baseline
	// SourceTokens is, for every selector of a cosigner that had a token at
	// export, whether or not it had a document of its own, the binding of
	// each token it had, by source name: enough to say which sources a
	// document would leave without a token, never a token's value. A
	// selector it does not list had none. It is nil when the export recorded
	// no tokens (a signer, or a cosigner whose tokens the export could not
	// read), and then nothing is known of tokens. The bindings sit beside
	// the context and the baseline and are in neither digest: a token is not
	// policy, so one set after the export does not make the export stale.
	SourceTokens policy.ExternalTokenBindings
}

// Baseline is the node's policy documents at export, by digest, with the
// policy set digest and the composite snapshot they had with the context.
type Baseline struct {
	// Documents is sorted by key.
	Documents       []policy.DocumentDigest
	PolicySetSHA256 string
	SnapshotSHA256  string
}

// NewExport is the export of ctx with a node's documents, taken at at. It
// computes the baseline's digests, and refuses a manifest the node could not
// hold: a key the role does not name, a key listed twice, or no default.
func NewExport(ctx *Context, docs []policy.DocumentDigest, at time.Time) (*Export, error) {
	if ctx == nil {
		return nil, errors.New("an export needs a context")
	}
	if at.IsZero() {
		return nil, errors.New("an export needs its time")
	}
	baseline, err := newBaseline(ctx, docs)
	if err != nil {
		return nil, err
	}
	// The file records whole seconds.
	return &Export{ExportedAt: at.UTC().Truncate(time.Second), Context: ctx, Baseline: baseline}, nil
}

// RecordSourceTokens records the bindings of every token a cosigner holds,
// by selector and source name: the whole of its tokens, so a selector it
// does not list is recorded as having none. A selector listed with no
// tokens is left out. Only a cosigner export records them, and each
// selector must be one a cosigner document can be keyed by, with at most
// MaxSourceTokenNames tokens under valid source names.
func (e *Export) RecordSourceTokens(all policy.ExternalTokenBindings) error {
	if e.Context.Role() != noderole.RoleCosigner {
		return fmt.Errorf("only a cosigner export records source tokens, not a %s one", e.Context.Role())
	}
	recorded := make(policy.ExternalTokenBindings, len(all))
	for selector, tokens := range all {
		if len(tokens) == 0 {
			continue
		}
		if err := policy.ValidateDocumentKey(e.Context.Role(), selector); err != nil {
			return fmt.Errorf("source tokens: %w", err)
		}
		if len(tokens) > MaxSourceTokenNames {
			return fmt.Errorf("source tokens of %s: %d tokens, at most %d", selector, len(tokens), MaxSourceTokenNames)
		}
		for name := range tokens {
			if !policy.IsExternalSourceName(name) {
				return fmt.Errorf("source tokens of %s: %q is not a source name", selector, name)
			}
		}
		recorded[selector] = maps.Clone(tokens)
	}
	if len(recorded) > MaxSourceTokenSelectors {
		return fmt.Errorf("source tokens: %d selectors, at most %d", len(recorded), MaxSourceTokenSelectors)
	}
	e.SourceTokens = recorded
	return nil
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func newBaseline(ctx *Context, docs []policy.DocumentDigest) (Baseline, error) {
	sorted := append([]policy.DocumentDigest(nil), docs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Key < sorted[j].Key })
	hasDefault := false
	for i, doc := range sorted {
		if err := policy.ValidateDocumentKey(ctx.Role(), doc.Key); err != nil {
			return Baseline{}, fmt.Errorf("baseline document: %w", err)
		}
		if i > 0 && sorted[i-1].Key == doc.Key {
			return Baseline{}, fmt.Errorf("baseline lists %s twice", doc.Key)
		}
		if !sha256Hex.MatchString(doc.SHA256) {
			return Baseline{}, fmt.Errorf("baseline document %s: digest must be 64 lowercase hex digits", doc.Key)
		}
		hasDefault = hasDefault || doc.Key == policy.DefaultKey
	}
	if !hasDefault {
		return Baseline{}, fmt.Errorf("baseline has no %s document; every node has one", policy.DefaultKey)
	}
	set := policy.PolicySetSHA256OfDigests(sorted)
	return Baseline{Documents: sorted, PolicySetSHA256: set, SnapshotSHA256: SnapshotSHA256(ctx.SHA256(), set)}, nil
}

type exportFile struct {
	Format        string          `json:"format"`
	ExportedAt    string          `json:"exported_at"`
	Role          string          `json:"role"`
	RulesVersion  int             `json:"rules_version"`
	Networks      []exportNetwork `json:"networks"`
	Assets        []exportAsset   `json:"assets"`
	ContextSHA256 string          `json:"context_sha256"`
	Baseline      exportBaseline  `json:"baseline"`
	// SourceTokens is absent when the export recorded no tokens, else it has
	// one entry per selector that had a token, sorted by key: possibly none,
	// written as an empty list.
	SourceTokens *[]exportSourceTokens `json:"source_tokens,omitempty"`
}

// exportSourceTokens is one selector's tokens, sorted by source name.
type exportSourceTokens struct {
	Key    string              `json:"key"`
	Tokens []exportSourceToken `json:"tokens"`
}

// exportSourceToken is one token's source name and binding, never its value.
type exportSourceToken struct {
	Source  string `json:"source"`
	Binding string `json:"binding"`
}

type exportNetwork struct {
	Network     string `json:"network"`
	GenesisHash string `json:"genesis_hash"`
}

type exportAsset struct {
	GenesisHash string `json:"genesis_hash"`
	AssetID     uint64 `json:"asset_id"`
	Name        string `json:"name"`
	UnitName    string `json:"unit_name"`
	Decimals    uint64 `json:"decimals"`
	Origin      string `json:"origin"`
}

type exportBaseline struct {
	Documents       []exportDocument `json:"documents"`
	PolicySetSHA256 string           `json:"policy_set_sha256"`
	SnapshotSHA256  string           `json:"snapshot_sha256"`
}

type exportDocument struct {
	Key    string `json:"key"`
	SHA256 string `json:"sha256"`
}

// Marshal encodes the export as indented JSON, networks sorted by token and
// assets by chain and ID, so equal exports encode alike.
func (e *Export) Marshal() ([]byte, error) {
	f := exportFile{
		Format:        ExportFormat,
		ExportedAt:    e.ExportedAt.UTC().Format(time.RFC3339),
		Role:          string(e.Context.Role()),
		RulesVersion:  e.Context.RulesVersion(),
		Networks:      []exportNetwork{},
		Assets:        []exportAsset{},
		ContextSHA256: e.Context.SHA256(),
		Baseline: exportBaseline{
			Documents:       []exportDocument{},
			PolicySetSHA256: e.Baseline.PolicySetSHA256,
			SnapshotSHA256:  e.Baseline.SnapshotSHA256,
		},
	}
	for token, genesis := range e.Context.Networks() {
		f.Networks = append(f.Networks, exportNetwork{Network: token, GenesisHash: genesis.String()})
	}
	sort.Slice(f.Networks, func(i, j int) bool { return f.Networks[i].Network < f.Networks[j].Network })
	for _, a := range e.Context.Assets().Assets() {
		f.Assets = append(f.Assets, exportAsset{
			GenesisHash: a.Genesis.String(), AssetID: a.AssetID,
			Name: a.Name, UnitName: a.UnitName, Decimals: a.Decimals, Origin: string(a.Origin),
		})
	}
	for _, doc := range e.Baseline.Documents {
		f.Baseline.Documents = append(f.Baseline.Documents, exportDocument{Key: doc.Key, SHA256: doc.SHA256})
	}
	if e.SourceTokens != nil {
		entries := make([]exportSourceTokens, 0, len(e.SourceTokens))
		for _, key := range slices.Sorted(maps.Keys(e.SourceTokens)) {
			entry := exportSourceTokens{Key: key, Tokens: []exportSourceToken{}}
			for _, source := range slices.Sorted(maps.Keys(e.SourceTokens[key])) {
				entry.Tokens = append(entry.Tokens, exportSourceToken{Source: source, Binding: e.SourceTokens[key][source].String()})
			}
			entries = append(entries, entry)
		}
		f.SourceTokens = &entries
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// ParseExport decodes a context file. It accepts only a file it can trust as
// a whole: the known format and rules version, no unknown fields, valid
// networks and assets, and digests that match what it recomputes from the
// file's own contents. A context file is an offline copy, not an authority;
// the digests only catch a damaged or hand-edited file.
func ParseExport(data []byte) (*Export, error) {
	if len(data) > MaxExportBytes {
		return nil, fmt.Errorf("context file is %d bytes, more than %d", len(data), MaxExportBytes)
	}
	// The format is read first, so a file of another format is refused as
	// that, not by the first field this one does not know.
	var format struct {
		Format string `json:"format"`
	}
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&format); err != nil {
		return nil, fmt.Errorf("context file: %w", err)
	}
	if format.Format != ExportFormat {
		return nil, fmt.Errorf("context file format %q is not %s", format.Format, ExportFormat)
	}
	var f exportFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("context file: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("context file: data after the context")
	}
	if f.RulesVersion != AdmissionRulesVersion {
		return nil, fmt.Errorf("context file uses admission rules version %d; this release supports %d", f.RulesVersion, AdmissionRulesVersion)
	}
	at, err := time.Parse(time.RFC3339, f.ExportedAt)
	if err != nil {
		return nil, fmt.Errorf("context file exported_at: %w", err)
	}

	networks := make(map[string]asaset.GenesisHash, len(f.Networks))
	chains := make(map[asaset.GenesisHash]string, len(f.Networks))
	for _, n := range f.Networks {
		genesis, err := asaset.ParseGenesisHash(n.GenesisHash)
		if err != nil {
			return nil, fmt.Errorf("network %q: %w", n.Network, err)
		}
		if _, dup := networks[n.Network]; dup {
			return nil, fmt.Errorf("network %q is listed twice", n.Network)
		}
		if other, dup := chains[genesis]; dup {
			return nil, fmt.Errorf("networks %q and %q name the same chain", other, n.Network)
		}
		networks[n.Network], chains[genesis] = genesis, n.Network
	}
	assets := make([]asaset.Asset, 0, len(f.Assets))
	for _, a := range f.Assets {
		genesis, err := asaset.ParseGenesisHash(a.GenesisHash)
		if err != nil {
			return nil, fmt.Errorf("asset %d: %w", a.AssetID, err)
		}
		assets = append(assets, asaset.Asset{
			Identity: asaset.Identity{Genesis: genesis, AssetID: a.AssetID},
			Name:     a.Name, UnitName: a.UnitName, Decimals: a.Decimals, Origin: asaset.Origin(a.Origin),
		})
	}
	table, err := asaset.NewTable(assets)
	if err != nil {
		return nil, fmt.Errorf("context file assets: %w", err)
	}
	ctx, err := FromParts(noderole.Role(f.Role), networks, table, f.RulesVersion)
	if err != nil {
		return nil, fmt.Errorf("context file: %w", err)
	}
	if got := ctx.SHA256(); got != f.ContextSHA256 {
		return nil, errors.New("context file's context_sha256 does not match its networks and assets")
	}

	docs := make([]policy.DocumentDigest, 0, len(f.Baseline.Documents))
	for _, d := range f.Baseline.Documents {
		docs = append(docs, policy.DocumentDigest{Key: d.Key, SHA256: d.SHA256})
	}
	e, err := NewExport(ctx, docs, at)
	if err != nil {
		return nil, fmt.Errorf("context file: %w", err)
	}
	if e.Baseline.PolicySetSHA256 != f.Baseline.PolicySetSHA256 {
		return nil, errors.New("context file's policy_set_sha256 does not match its baseline documents")
	}
	if e.Baseline.SnapshotSHA256 != f.Baseline.SnapshotSHA256 {
		return nil, errors.New("context file's snapshot_sha256 does not match its context and baseline")
	}
	if err := e.parseSourceTokens(f.SourceTokens); err != nil {
		return nil, fmt.Errorf("context file: %w", err)
	}
	return e, nil
}

// parseSourceTokens reads the file's source token bindings, when it has
// them: one entry per selector that had a token, sorted by key, each listed
// once and with at least one token, its tokens sorted by source name and
// each listed once. RecordSourceTokens checks the role, the counts and the
// names.
func (e *Export) parseSourceTokens(entries *[]exportSourceTokens) error {
	if entries == nil {
		return nil
	}
	all := make(policy.ExternalTokenBindings, len(*entries))
	for i, entry := range *entries {
		if i > 0 && (*entries)[i-1].Key >= entry.Key {
			return fmt.Errorf("source_tokens must be sorted by key and list each key once (%s)", entry.Key)
		}
		tokens, err := parseSelectorTokens(entry)
		if err != nil {
			return err
		}
		all[entry.Key] = tokens
	}
	return e.RecordSourceTokens(all)
}

// parseSelectorTokens reads one selector's tokens: at least one, sorted by
// source name, each listed once, each with a valid binding.
func parseSelectorTokens(entry exportSourceTokens) (map[string]policy.ExternalTokenBinding, error) {
	if len(entry.Tokens) == 0 {
		return nil, fmt.Errorf("source tokens of %s: none; a selector without tokens is not listed", entry.Key)
	}
	tokens := make(map[string]policy.ExternalTokenBinding, len(entry.Tokens))
	for i, token := range entry.Tokens {
		if i > 0 && entry.Tokens[i-1].Source >= token.Source {
			return nil, fmt.Errorf("source tokens of %s must be sorted by source and list each once", entry.Key)
		}
		binding, err := policy.ParseExternalTokenBinding(token.Binding)
		if err != nil {
			return nil, fmt.Errorf("source tokens of %s, source %q: %w", entry.Key, token.Source, err)
		}
		tokens[token.Source] = binding
	}
	return tokens, nil
}
