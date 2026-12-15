// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package aplocalnet configures APlane for a local AlgoKit LocalNet.
package aplocalnet

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"

	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/yamledit"
	"gopkg.in/yaml.v3"
)

const (
	NetworkID           = "localnet"
	PluginName          = "algokit-localnet"
	DefaultAlgodURL     = "http://localhost:4001"
	DefaultIndexerURL   = "http://localhost:8980"
	DefaultAlgodToken   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	DefaultApplyTimeout = 15 * time.Second
)

// Options controls LocalNet setup.
type Options struct {
	ClientDataDir string
	SignerDataDir string
	AlgodURL      string
	AlgodToken    string
	KMDURL        string
	// IndexerURL is the LocalNet Indexer the signer may read a rotating
	// account's last rekey from, when given by flag or
	// APLANE_LOCALNET_INDEXER_URL. It shares the LocalNet token. Empty means
	// none was given: the signer gets DefaultIndexerURL only if its config
	// has no localnet indexer entry.
	IndexerURL string
}

// LocalNetInfo describes the reachable LocalNet.
type LocalNetInfo struct {
	AlgodURL    string
	GenesisID   string
	GenesisHash string
	LastRound   uint64
}

// ApplyResult describes mutations made by Apply.
type ApplyResult struct {
	LocalNet                LocalNetInfo
	SignerConfigPath        string
	SignerConfigChanged     bool
	ClientConfigPath        string
	ClientConfigChanged     bool
	PluginConfigPath        string
	PluginActivationChanged bool
	PluginAvailable         bool
	EnvConfigPath           string
	EnvConfigChanged        bool
	// SignerIndexer says which LocalNet Indexer the signer config names
	// after the apply, by host, and whether an entry already there was kept.
	SignerIndexer string
	Warnings      []string
}

// NormalizeOptions fills in LocalNet endpoint defaults.
func NormalizeOptions(opts Options) Options {
	opts.ClientDataDir = strings.TrimSpace(opts.ClientDataDir)
	opts.SignerDataDir = strings.TrimSpace(opts.SignerDataDir)
	opts.AlgodURL = NormalizeEndpointURL(firstNonEmpty(
		opts.AlgodURL,
		os.Getenv("APLANE_LOCALNET_ALGOD_URL"),
		DefaultAlgodURL,
	))
	opts.KMDURL = NormalizeEndpointURL(firstNonEmpty(
		opts.KMDURL,
		os.Getenv("APLANE_LOCALNET_KMD_URL"),
	))
	opts.IndexerURL = NormalizeEndpointURL(firstNonEmpty(
		opts.IndexerURL,
		os.Getenv("APLANE_LOCALNET_INDEXER_URL"),
	))
	opts.AlgodToken = firstNonEmpty(
		opts.AlgodToken,
		os.Getenv("APLANE_LOCALNET_TOKEN"),
		DefaultAlgodToken,
	)
	return opts
}

// NormalizeEndpointURL trims user-supplied endpoint text while preserving the
// scheme, host, port, and path.
func NormalizeEndpointURL(raw string) string {
	raw = strings.TrimSpace(raw)
	return strings.TrimRight(raw, "/")
}

// CheckReachable confirms algod is reachable and returns its genesis metadata.
func CheckReachable(ctx context.Context, opts Options) (LocalNetInfo, error) {
	opts = NormalizeOptions(opts)
	if opts.AlgodURL == "" {
		return LocalNetInfo{}, fmt.Errorf("algod URL is required")
	}

	client, err := algod.MakeClient(opts.AlgodURL, opts.AlgodToken)
	if err != nil {
		return LocalNetInfo{}, fmt.Errorf("create algod client: %w", err)
	}

	status, err := client.Status().Do(ctx)
	if err != nil {
		return LocalNetInfo{}, fmt.Errorf("read algod status from %s: %w", opts.AlgodURL, err)
	}
	version, err := client.Versions().Do(ctx)
	if err != nil {
		return LocalNetInfo{}, fmt.Errorf("read algod versions from %s: %w", opts.AlgodURL, err)
	}

	genesisHash, err := apconfig.CanonicalGenesisHash(base64.StdEncoding.EncodeToString(version.GenesisHash))
	if err != nil {
		return LocalNetInfo{}, fmt.Errorf("localnet genesis hash from algod is invalid: %w", err)
	}

	return LocalNetInfo{
		AlgodURL:    opts.AlgodURL,
		GenesisID:   version.GenesisID,
		GenesisHash: genesisHash,
		LastRound:   status.LastRound,
	}, nil
}

// ValidateOptions refuses options the signer could not start with. An
// Indexer URL must pass the signer's own rule for networks.<net>.indexer.
func ValidateOptions(opts Options) error {
	if opts.IndexerURL != "" {
		if err := apconfig.ValidateIndexerServer(opts.IndexerURL); err != nil {
			return fmt.Errorf("--indexer-url (or APLANE_LOCALNET_INDEXER_URL) is %w, such as %s", err, DefaultIndexerURL)
		}
	}
	return nil
}

// Apply checks LocalNet reachability and updates the explicitly supplied target
// data roots. A non-empty SignerDataDir updates apsigner config.yaml; a
// non-empty ClientDataDir updates apclient config/plugin/env state.
func Apply(ctx context.Context, opts Options) (ApplyResult, error) {
	opts = NormalizeOptions(opts)
	if opts.SignerDataDir == "" && opts.ClientDataDir == "" {
		return ApplyResult{}, fmt.Errorf("at least one of signer data directory or client data directory is required")
	}
	if err := ValidateOptions(opts); err != nil {
		return ApplyResult{}, err
	}

	info, err := CheckReachable(ctx, opts)
	if err != nil {
		return ApplyResult{}, err
	}

	result := ApplyResult{
		LocalNet: info,
	}
	if opts.SignerDataDir != "" {
		// Planned before the write, which follows the same rule.
		plan, err := PlanSignerIndexer(opts.SignerDataDir, info.AlgodURL, opts.IndexerURL)
		if err != nil {
			return ApplyResult{}, err
		}
		signerChanged, signerPath, err := EnsureSignerLocalnetConfig(opts.SignerDataDir, info, opts.AlgodToken, opts.IndexerURL)
		if err != nil {
			return ApplyResult{}, err
		}
		result.SignerConfigPath = signerPath
		result.SignerConfigChanged = signerChanged
		result.SignerIndexer = plan.String()
		if warning := plan.warning(info.AlgodURL); warning != "" {
			result.Warnings = append(result.Warnings, warning)
		}
	}
	if opts.ClientDataDir != "" {
		clientChanged, clientPath, err := EnsureClientLocalnetConfig(opts.ClientDataDir, info, opts.AlgodToken)
		if err != nil {
			return ApplyResult{}, err
		}
		pluginChanged, pluginPath, err := EnsurePluginActivated(opts.ClientDataDir)
		if err != nil {
			return ApplyResult{}, err
		}
		envChanged, envPath, envWarnings, err := EnsureLocalnetEnvConfig(opts.ClientDataDir, opts.KMDURL)
		if err != nil {
			return ApplyResult{}, err
		}
		result.ClientConfigPath = clientPath
		result.ClientConfigChanged = clientChanged
		result.PluginConfigPath = pluginPath
		result.PluginActivationChanged = pluginChanged
		result.PluginAvailable = PluginAvailable(opts.ClientDataDir)
		result.EnvConfigPath = envPath
		result.EnvConfigChanged = envChanged
		if !result.PluginAvailable {
			result.Warnings = append(result.Warnings,
				fmt.Sprintf("%s is enabled but not installed under %s",
					PluginName,
					filepath.Join(opts.ClientDataDir, discovery.AvailableDirName, PluginName),
				),
			)
		}
		result.Warnings = append(result.Warnings, envWarnings...)
		result.Warnings = append(result.Warnings, clientConfigWarnings(opts.ClientDataDir)...)
	}
	return result, nil
}

// NoDefaultIndexerWarning is the line Apply reports when the signer is left
// with no LocalNet Indexer because the algod URL given is not the default
// LocalNet's.
const NoDefaultIndexerWarning = "no LocalNet Indexer was written for the signer, since the algod URL is not the default; pass --indexer-url to give it one"

// IndexerPlan is the LocalNet Indexer the signer config names once an apply
// has run: Host is its server's host, empty for none, and Kept reports that
// an entry already in the config is left as it is.
type IndexerPlan struct {
	Host string
	Kept bool
}

// PlanSignerIndexer reports what an apply leaves in the signer config at
// dataDir for algodURL and the given indexerURL, by the rule
// EnsureSignerLocalnetConfig follows: a given URL is written; without one an
// existing entry is kept, and otherwise the default is written beside the
// default algod only.
func PlanSignerIndexer(dataDir, algodURL, indexerURL string) (IndexerPlan, error) {
	if indexerURL != "" {
		return IndexerPlan{Host: serverHost(indexerURL)}, nil
	}
	doc, err := yamledit.LoadDocument(filepath.Join(dataDir, "config.yaml"))
	if err != nil {
		return IndexerPlan{}, err
	}
	root, err := yamledit.DocumentMapping(doc)
	if err != nil {
		return IndexerPlan{}, err
	}
	if entry := yamledit.MappingValue(yamledit.MappingValue(yamledit.MappingValue(root, "networks"), NetworkID), "indexer"); entry != nil {
		server := ""
		if v := yamledit.MappingValue(entry, "server"); v != nil && v.Kind == yaml.ScalarNode {
			server = v.Value
		}
		return IndexerPlan{Host: serverHost(server), Kept: true}, nil
	}
	if defaultLocalnetAlgod(algodURL) {
		return IndexerPlan{Host: serverHost(DefaultIndexerURL)}, nil
	}
	return IndexerPlan{}, nil
}

// serverHost is a server URL's host, the only part shown, since a URL may
// carry a credential; empty for an empty URL.
func serverHost(server string) string {
	if server == "" {
		return ""
	}
	u, err := url.Parse(server)
	if err != nil || u.Host == "" {
		return "an entry that is not a URL"
	}
	return u.Host
}

// String words the plan for the tool's output.
func (p IndexerPlan) String() string {
	switch {
	case p.Host != "" && p.Kept:
		return p.Host + ", already in the signer config, left as it is"
	case p.Host != "":
		return p.Host
	case p.Kept:
		return "none: the signer config's entry is empty, left as it is"
	}
	return "none: pass --indexer-url for a non-default algod"
}

// warning is what an apply beside a non-default algod has to say about the
// Indexer: an entry kept from before may have been written for another
// algod, and with none the operator may want to give one.
func (p IndexerPlan) warning(algodURL string) string {
	switch {
	case defaultLocalnetAlgod(algodURL):
		return ""
	case p.Host != "" && p.Kept:
		return fmt.Sprintf("the signer config's LocalNet Indexer at %s was left as it is, but it may have been written for another algod than %s; pass --indexer-url to replace it", p.Host, serverHost(algodURL))
	case p.Host == "":
		return NoDefaultIndexerWarning
	}
	return ""
}

// defaultLocalnetAlgod reports whether algodURL is this tool's own default
// LocalNet algod, beside which the default Indexer listens.
func defaultLocalnetAlgod(algodURL string) bool {
	return NormalizeEndpointURL(algodURL) == DefaultAlgodURL
}

// EnsureSignerLocalnetConfig writes networks.localnet algod, indexer and
// genesis_hash settings to apsigner config.yaml. A given indexerURL is
// written. Without one, DefaultIndexerURL is written only when info's algod
// URL is the default LocalNet algod and the config has no localnet indexer
// entry: with another algod the default port may not be that LocalNet's
// Indexer, and the algod token is not sent to whatever listens there; an
// entry the operator set, or emptied to turn the lookup off, is left alone.
// The Indexer uses the LocalNet token, as every AlgoKit LocalNet service
// does.
func EnsureSignerLocalnetConfig(dataDir string, info LocalNetInfo, algodToken, indexerURL string) (bool, string, error) {
	if dataDir == "" {
		return false, "", fmt.Errorf("signer data directory is required")
	}
	if err := requireDir(dataDir, "signer data directory"); err != nil {
		return false, "", err
	}
	canonicalGenesisHash, err := apconfig.CanonicalGenesisHash(info.GenesisHash)
	if err != nil {
		return false, "", fmt.Errorf("invalid localnet genesis hash: %w", err)
	}
	info.GenesisHash = canonicalGenesisHash
	if err := ValidateOptions(Options{IndexerURL: indexerURL}); err != nil {
		return false, "", err
	}

	path := filepath.Join(dataDir, "config.yaml")
	doc, err := yamledit.LoadDocument(path)
	if err != nil {
		return false, path, err
	}

	root, err := yamledit.DocumentMapping(doc)
	if err != nil {
		return false, path, err
	}

	changed := false
	networks, didChange, err := yamledit.EnsureMapping(root, "networks")
	if err != nil {
		return false, path, err
	}
	changed = changed || didChange
	localnet, didChange, err := yamledit.EnsureMapping(networks, NetworkID)
	if err != nil {
		return false, path, err
	}
	changed = changed || didChange
	algodCfg, didChange, err := yamledit.EnsureMapping(localnet, "algod")
	if err != nil {
		return false, path, err
	}
	changed = changed || didChange

	changed = yamledit.SetScalar(algodCfg, "server", info.AlgodURL, 0) || changed
	changed = yamledit.SetScalar(algodCfg, "token", algodToken, yaml.DoubleQuotedStyle) || changed
	if indexerURL == "" && defaultLocalnetAlgod(info.AlgodURL) && yamledit.MappingValue(localnet, "indexer") == nil {
		indexerURL = DefaultIndexerURL
	}
	if indexerURL != "" {
		indexerCfg, didChange, err := yamledit.EnsureMapping(localnet, "indexer")
		if err != nil {
			return false, path, err
		}
		changed = changed || didChange
		changed = yamledit.SetScalar(indexerCfg, "server", indexerURL, 0) || changed
		changed = yamledit.SetScalar(indexerCfg, "token", algodToken, yaml.DoubleQuotedStyle) || changed
	}
	changed = yamledit.SetScalar(localnet, "genesis_hash", info.GenesisHash, yaml.DoubleQuotedStyle) || changed

	if !changed {
		return false, path, nil
	}
	if err := yamledit.WriteDocument(path, doc, 0o600); err != nil {
		return false, path, fmt.Errorf("write signer config %s: %w", path, err)
	}
	return true, path, nil
}

// EnsureClientLocalnetConfig makes localnet the default apshell network and
// ensures its algod settings are present. Existing non-empty networks_allowed
// lists are extended so the new default remains valid.
func EnsureClientLocalnetConfig(clientDataDir string, info LocalNetInfo, algodToken string) (bool, string, error) {
	if clientDataDir == "" {
		return false, "", fmt.Errorf("client data directory is required")
	}
	if err := os.MkdirAll(clientDataDir, 0o755); err != nil {
		return false, "", fmt.Errorf("create client data directory %s: %w", clientDataDir, err)
	}

	path := apconfig.GetConfigPath(clientDataDir)
	doc, err := yamledit.LoadDocument(path)
	if err != nil {
		return false, path, err
	}
	root, err := yamledit.DocumentMapping(doc)
	if err != nil {
		return false, path, err
	}

	changed := yamledit.SetScalar(root, "network", NetworkID, 0)
	if allowed := yamledit.MappingValue(root, "networks_allowed"); allowed != nil {
		if allowed.Kind != yaml.SequenceNode {
			return false, path, fmt.Errorf("networks_allowed must be a sequence")
		}
		if len(allowed.Content) > 0 && !yamledit.SequenceContains(allowed, NetworkID) {
			allowed.Content = append(allowed.Content, yamledit.StringNode(NetworkID, 0))
			changed = true
		}
	}

	networks, didChange, err := yamledit.EnsureMapping(root, "networks")
	if err != nil {
		return false, path, err
	}
	changed = changed || didChange
	localnet, didChange, err := yamledit.EnsureMapping(networks, NetworkID)
	if err != nil {
		return false, path, err
	}
	changed = changed || didChange
	algodCfg, didChange, err := yamledit.EnsureMapping(localnet, "algod")
	if err != nil {
		return false, path, err
	}
	changed = changed || didChange

	changed = yamledit.SetScalar(algodCfg, "server", info.AlgodURL, 0) || changed
	changed = yamledit.SetScalar(algodCfg, "token", algodToken, yaml.DoubleQuotedStyle) || changed

	if !changed {
		return false, path, nil
	}
	if err := yamledit.WriteDocument(path, doc, 0o644); err != nil {
		return false, path, fmt.Errorf("write client config %s: %w", path, err)
	}
	return true, path, nil
}

// EnsurePluginActivated adds algokit-localnet to APCLIENT_DATA/plugins.yaml.
func EnsurePluginActivated(clientDataDir string) (bool, string, error) {
	if clientDataDir == "" {
		return false, "", fmt.Errorf("client data directory is required")
	}
	if err := os.MkdirAll(clientDataDir, 0o755); err != nil {
		return false, "", fmt.Errorf("create client data directory %s: %w", clientDataDir, err)
	}
	path := filepath.Join(clientDataDir, discovery.ActivationConfigName)
	changed, err := discovery.Enable(clientDataDir, PluginName)
	return changed, path, err
}

// EnsureLocalnetEnvConfig persists plugin-only LocalNet endpoint overrides in
// the install environment script so apconsole passes them to plugin processes
// after restart. Empty kmdURL means no plugin env override is required.
func EnsureLocalnetEnvConfig(clientDataDir string, kmdURL string) (bool, string, []string, error) {
	kmdURL = NormalizeEndpointURL(kmdURL)
	if kmdURL == "" {
		return false, "", nil, nil
	}
	envPath, ok := findEnvScript(clientDataDir)
	if !ok {
		return false, "", []string{
			fmt.Sprintf("KMD URL override was not persisted; export APLANE_LOCALNET_KMD_URL=%s before starting apconsole", kmdURL),
		}, nil
	}

	data, err := os.ReadFile(envPath)
	if err != nil {
		return false, envPath, nil, fmt.Errorf("read env config %s: %w", envPath, err)
	}

	line := fmt.Sprintf("export APLANE_LOCALNET_KMD_URL=%s", shellQuote(kmdURL))
	updated, changed := setShellExportLine(string(data), "APLANE_LOCALNET_KMD_URL", line)
	if !changed {
		return false, envPath, nil, nil
	}
	if err := fsutil.ReplaceFile(envPath, []byte(updated), 0o644); err != nil {
		return false, envPath, nil, fmt.Errorf("write env config %s: %w", envPath, err)
	}
	return true, envPath, nil, nil
}

// PluginAvailable reports whether the LocalNet plugin payload is installed in
// the client plugin catalog.
func PluginAvailable(clientDataDir string) bool {
	if clientDataDir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(clientDataDir, discovery.AvailableDirName, PluginName))
	return err == nil && info.IsDir()
}

func findEnvScript(clientDataDir string) (string, bool) {
	clientDataDir = strings.TrimSpace(clientDataDir)
	if clientDataDir == "" {
		return "", false
	}
	candidates := []string{
		filepath.Join(filepath.Dir(clientDataDir), "apenv.sh"),
		filepath.Join(clientDataDir, "apenv.sh"),
	}
	for _, path := range candidates {
		info, err := os.Stat(path)
		if err == nil && !info.IsDir() {
			return path, true
		}
	}
	return "", false
}

func setShellExportLine(text string, name string, line string) (string, bool) {
	lines := strings.SplitAfter(text, "\n")
	prefix := "export " + name + "="
	changed := false
	replaced := false
	for i, existing := range lines {
		trimmed := strings.TrimSpace(existing)
		if strings.HasPrefix(trimmed, prefix) {
			replaced = true
			newLine := line + "\n"
			if existing == newLine {
				continue
			}
			lines[i] = newLine
			changed = true
		}
	}
	if !replaced {
		if text != "" && !strings.HasSuffix(text, "\n") {
			lines = append(lines, "\n")
		}
		lines = append(lines, line+"\n")
		changed = true
	}
	return strings.Join(lines, ""), changed
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func clientConfigWarnings(clientDataDir string) []string {
	if clientDataDir == "" {
		return nil
	}
	if _, err := apconfig.LoadConfig(clientDataDir); err != nil {
		return []string{fmt.Sprintf("could not inspect apclient config.yaml: %v", err)}
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func requireDir(path, label string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s %s is not accessible: %w", label, path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s %s is not a directory", label, path)
	}
	return nil
}
