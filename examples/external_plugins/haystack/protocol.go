package main

// Wire shapes of the aplane-plugin/2 protocol, as docs/ARCH_PLUGINS.md
// specifies them. The plugin keeps its own copies rather than importing
// aplane's internal packages, like every external plugin.

type initializeParams struct {
	Network    string `json:"network"`
	AlgodURL   string `json:"algodUrl"`
	AlgodToken string `json:"algodToken"`
}

type initializeResult struct {
	Success  bool   `json:"success"`
	Message  string `json:"message,omitempty"`
	Protocol string `json:"protocol"`
}

type executeParams struct {
	Command string      `json:"command"`
	Args    []string    `json:"args"`
	Context execContext `json:"context"`
}

type execContext struct {
	Accounts     []string          `json:"accounts"`
	Assets       []contextAsset    `json:"assets,omitempty"`
	AddressMap   map[string]string `json:"addressMap,omitempty"`
	Network      string            `json:"network"`
	Continuation map[string]any    `json:"continuation,omitempty"`
}

type contextAsset struct {
	AssetID  uint64 `json:"assetId"`
	Name     string `json:"name,omitempty"`
	UnitName string `json:"unitName,omitempty"`
	Decimals uint64 `json:"decimals"`
}

type executeResult struct {
	Success          bool                `json:"success"`
	Message          string              `json:"message,omitempty"`
	Transactions     []transactionIntent `json:"transactions,omitempty"`
	Data             any                 `json:"data,omitempty"`
	Presentation     *presentation       `json:"presentation,omitempty"`
	RequiresApproval bool                `json:"requiresApproval,omitempty"`
	Continuation     *continuation       `json:"continuation,omitempty"`
	PluginSigners    []pluginSigner      `json:"pluginSigners,omitempty"`
	GroupMode        string              `json:"groupMode,omitempty"`
}

type transactionIntent struct {
	Type    string `json:"type"`
	Encoded string `json:"encoded"`
}

type pluginSigner struct {
	Address   string `json:"address"`
	Kind      string `json:"kind"`
	SignerRef string `json:"signerRef"`
}

type continuation struct {
	Command string         `json:"command"`
	Args    []string       `json:"args"`
	Context map[string]any `json:"context"`
}

type presentation struct {
	Title    string                `json:"title,omitempty"`
	Summary  string                `json:"summary,omitempty"`
	Sections []presentationSection `json:"sections,omitempty"`
}

type presentationSection struct {
	Kind    string             `json:"kind"`
	Title   string             `json:"title,omitempty"`
	Text    string             `json:"text,omitempty"`
	Items   []presentationItem `json:"items,omitempty"`
	Columns []string           `json:"columns,omitempty"`
	Rows    []presentationRow  `json:"rows,omitempty"`
}

type presentationItem struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

type presentationRow struct {
	Cells []string `json:"cells"`
}

type signTransactionsParams struct {
	Requests []signRequest `json:"requests"`
}

type signRequest struct {
	Index     int    `json:"index"`
	Address   string `json:"address"`
	SignerRef string `json:"signerRef"`
	Encoded   string `json:"encoded"`
}

type signTransactionsResult struct {
	Signed []signedEntry `json:"signed"`
}

type signedEntry struct {
	Index   int    `json:"index"`
	Encoded string `json:"encoded"`
}

func failure(message string) executeResult {
	return executeResult{Success: false, Message: message}
}
