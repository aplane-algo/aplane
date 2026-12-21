// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

const (
	policySubcommand      = "policy"
	backupSubcommand      = "backup"
	restoreSubcommand     = "restore"
	changePassSubcommand  = "changepass"
	templateSubcommand    = "template"
	keyTypeSubcommand     = "keytype"
	cosignerSubcommand    = "cosigner"
	asaSubcommand         = "asa"
	clientsSubcommand     = "clients"
	changesSubcommand     = "changes"
	inspectSubcommand     = "inspect"
	endpointSubcommand    = "endpoint"
	generationsSubcommand = "generations"
	archiveSubcommand     = "archive"
	sourceSubcommand      = "source"
	keySubcommand         = "key"
	rotateSubcommand      = "rotate"
	settingsSubcommand    = "settings"
	lockSubcommand        = "lock"

	testModeListCommand     = "list"
	testModeGenerateCommand = "generate"
	testModeImportCommand   = "import"
	testModeUnlockCommand   = "unlock"
)

type productionCommandKind uint8

const (
	productionPolicy productionCommandKind = iota + 1
	productionChanges
	productionInspect
	productionCatalog
	productionStore
)

// productionSubcommands is the single production command catalog used by both
// dispatch and the production/testmode collision guard.
var productionSubcommands = map[string]productionCommandKind{
	policySubcommand:      productionPolicy,
	backupSubcommand:      productionStore,
	restoreSubcommand:     productionStore,
	changePassSubcommand:  productionStore,
	templateSubcommand:    productionCatalog,
	keyTypeSubcommand:     productionCatalog,
	cosignerSubcommand:    productionCatalog,
	asaSubcommand:         productionCatalog,
	clientsSubcommand:     productionCatalog,
	changesSubcommand:     productionChanges,
	inspectSubcommand:     productionInspect,
	endpointSubcommand:    productionCatalog,
	generationsSubcommand: productionCatalog,
	archiveSubcommand:     productionCatalog,
	sourceSubcommand:      productionCatalog,
	keySubcommand:         productionCatalog,
	rotateSubcommand:      productionCatalog,
	settingsSubcommand:    productionCatalog,
	lockSubcommand:        productionCatalog,
}

// classifyProductionSubcommand returns the kind of the production command
// args name, or 0 when they name none.
func classifyProductionSubcommand(args []string) productionCommandKind {
	if len(args) == 0 {
		return 0
	}
	return productionSubcommands[args[0]]
}
