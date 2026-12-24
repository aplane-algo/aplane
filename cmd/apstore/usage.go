// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"fmt"
	"os"
)

func apstoreUsage() {
	fmt.Fprintf(os.Stderr, "apstore - Signer keystore management\n\n")
	fmt.Fprintf(os.Stderr, "Usage:\n")
	fmt.Fprintf(os.Stderr, "  apstore [-d path] initialize [--role signer|cosigner]\n")
	fmt.Fprintf(os.Stderr, "  apstore [-d path] permissions <preflight|audit|migrate|prepare-managed-root --uid UID --gid GID|convert-managed --uid UID --gid GID>\n")
	fmt.Fprintf(os.Stderr, "  apstore [-d path] rebuild <archive-path> [--role signer|cosigner] [--address ADDRESS ...]\n")
	fmt.Fprintf(os.Stderr, "  apstore [-d path] verify <backup-dir|archive-path>\n")
	fmt.Fprintf(os.Stderr, "  apstore [-d path] generations prune [--all-priors] [--yes]\n")
	fmt.Fprintf(os.Stderr, "  apstore [-d path] policy check\n")
	fmt.Fprintf(os.Stderr, "  apstore [-d path] policy verify\n")
	fmt.Fprintf(os.Stderr, "  apstore [-d path] policy sign\n")
	fmt.Fprintf(os.Stderr, "  apstore [-d path] keys list\n")
	fmt.Fprintf(os.Stderr, "  apstore [-d path] template repair [repin <key_type>...] [drop <key_type>...] [--confirm]\n")
	fmt.Fprintf(os.Stderr, "  apstore [-d path] source token discard <selector> [--yes]\n")
	fmt.Fprintf(os.Stderr, "  apstore [-d path] changes discard [--yes]\n")
	fmt.Fprintf(os.Stderr, "\nverify answers whether every key in a backup would restore: it lists each key\n")
	fmt.Fprintf(os.Stderr, "a restore would skip, with the reason, and exits non-zero if there is any.\n")
	fmt.Fprintf(os.Stderr, "rebuild skips such a key, says so, and rebuilds the rest.\n")
	fmt.Fprintf(os.Stderr, "\ntemplate repair lists the template records that put the store into recovery at\n")
	fmt.Fprintf(os.Stderr, "unlock. Name every one under repin (an external edit: pin the stored template)\n")
	fmt.Fprintf(os.Stderr, "or drop (remove the record); without --confirm it changes nothing.\n")
	fmt.Fprintf(os.Stderr, "\nsource token discard deletes a selector's source token file that no longer\n")
	fmt.Fprintf(os.Stderr, "decrypts, which keeps the signer in recovery, without reading it.\n")
	fmt.Fprintf(os.Stderr, "\nchanges discard deletes the clients' change queue that the daemon cannot read,\n")
	fmt.Fprintf(os.Stderr, "which refuses every client's proposal until it is gone, without reading it.\n")
	fmt.Fprintf(os.Stderr, "\nOptions:\n")
	fmt.Fprintf(os.Stderr, "  -d path              Data directory (or set APSIGNER_DATA env var)\n")
	fmt.Fprintf(os.Stderr, "\nExamples:\n")
	fmt.Fprintf(os.Stderr, "  apstore initialize\n")
	fmt.Fprintf(os.Stderr, "  apstore initialize --role cosigner\n")
	fmt.Fprintf(os.Stderr, "  apstore rebuild /mnt/usb/aplane-backup.tar.gz\n")
	fmt.Fprintf(os.Stderr, "  apstore rebuild /mnt/usb/aplane-cosigner-backup.tar.gz --role cosigner\n")
	fmt.Fprintf(os.Stderr, "  apstore verify /mnt/usb/backup/aplane-backup-20260423-010203.000000000.tar.gz\n")
	fmt.Fprintf(os.Stderr, "  apstore policy check\n")
	fmt.Fprintf(os.Stderr, "  apstore policy sign\n")
	fmt.Fprintf(os.Stderr, "  apstore keys list\n")
	fmt.Fprintf(os.Stderr, "  apstore template repair\n")
	fmt.Fprintf(os.Stderr, "  apstore template repair repin example.escrow.v1 drop example.retired.v1 --confirm\n")
}
