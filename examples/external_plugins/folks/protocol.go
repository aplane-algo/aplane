package main

// Wire shapes of the aplane-plugin/2 protocol, as docs/ARCH_PLUGINS.md
// specifies them. The plugin keeps its own copies rather than importing
// aplane's internal packages, like every external plugin.

const pluginProtocol = "aplane-plugin/2"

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
	Assets     []contextAsset    `json:"assets,omitempty"`
	AddressMap map[string]string `json:"addressMap,omitempty"`
	Network    string            `json:"network"`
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
}

type transactionIntent struct {
	Type    string `json:"type"`
	Encoded string `json:"encoded"`
}

type presentation struct {
	Title    string                `json:"title,omitempty"`
	Summary  string                `json:"summary,omitempty"`
	Sections []presentationSection `json:"sections,omitempty"`
}

type presentationSection struct {
	Kind    string             `json:"kind"`
	Title   string             `json:"title,omitempty"`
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
