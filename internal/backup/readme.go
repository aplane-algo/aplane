// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package backup

import (
	"fmt"
	"os"
	"path/filepath"
)

// ReadmeContent is the README.md content written to backup directories
const ReadmeContent = `# Signer Key Backup

This backup contains encrypted private keys backed up from Signer.

Backups are normally packaged as a .tar.gz archive containing this README, an
apb/ directory, policies/ and source_tokens/ directories when keys have them,
and manifest.sealed. If you extracted the archive first, the
same instructions apply to the extracted directory.

manifest.sealed describes the archive: it lists every other member with its
SHA-256 digest and records the source node role. It is encrypted with the same
envelope as the .apb payloads, under the same export passphrase, so APlane can
detect a member that was removed, added, or altered after the backup was made.

## File Format

Each ` + "`.apb`" + ` file is named after the Algorand address it controls (e.g., ` + "`ABC123...XYZ.apb`" + `).

Each file is self-contained: it can be decrypted with only the file and the export passphrase (no additional metadata files are needed).

Each encrypted payload is the complete canonical managed credential record,
including durable signing metadata.

A key's own policy travels with it: policies/<key>.apb holds the
key's exact v1 policy document in the same encryption envelope, and restore
installs it with the key. A cosigner key's source tokens travel the same
way: source_tokens/<key>.apb holds the tokens its policy's external sources
authenticate with, each bound to the destination it was set for
(aplane.source-tokens.v2), and restore writes them with the key. Anyone with this backup and its export passphrase can read them. Backups
do not contain the node's default policy or the node default's source tokens,
approval settings, network mappings, templates, endpoints, algod tokens, or
operator config.

## Encryption Format (envelope_version 2)

Each ` + "`.apb`" + ` file is a JSON document with these fields:

- ` + "`envelope_version`" + `: Always 2 (self-contained standalone format)
- ` + "`salt`" + `: Base64-encoded 32-byte random salt for Argon2id key derivation
- ` + "`nonce`" + `: Base64-encoded 12-byte random nonce for AES-256-GCM
- ` + "`ciphertext`" + `: Base64-encoded AES-256-GCM encrypted data
- ` + "`kdf_time`" + `: Argon2id iterations (2 in this release)
- ` + "`kdf_memory`" + `: Argon2id memory in KiB (65536 = 64 MiB in this release)
- ` + "`kdf_threads`" + `: Argon2id parallelism (4 in this release)

### Key Derivation

The encryption key is derived using Argon2id with the ` + "`kdf_time`" + `, ` + "`kdf_memory`" + `, and ` + "`kdf_threads`" + ` values recorded in the file (written by this release as):

- Time (iterations): 2
- Memory: 64 MiB (65536 KiB)
- Threads: 4
- Output key length: 32 bytes (AES-256)

### Decryption Steps

1. Parse the JSON file
2. Base64-decode the ` + "`salt`" + `, ` + "`nonce`" + `, and ` + "`ciphertext`" + ` fields
3. Derive the AES-256 key: ` + "`Argon2id(passphrase, salt, time=kdf_time, memory=kdf_memory, threads=kdf_threads, keyLen=32)`" + `
4. Decrypt using AES-256-GCM with the derived key and nonce
5. The decrypted plaintext is one canonical managed credential JSON object.

## Restoring Keys

### Using apadmin (Recommended)

Import, preview, and apply through the running signer daemon:

` + "```bash" + `
apadmin backup import /path/to/this/backup.tar.gz
apadmin restore preview this-backup.tar.gz
apadmin restore apply this-backup.tar.gz
` + "```" + `

Or apply only one address:

` + "```bash" + `
apadmin restore apply this-backup.tar.gz --address <ADDRESS>
` + "```" + `

You will be prompted for the export passphrase used to encrypt the backup.
A key the destination cannot use, such as one of a key type it does not
support, is listed by the preview and skipped by the restore with its policy
and source tokens; the other keys restore. Naming a skipped key with ` + "`--address`" + ` refuses the
restore.
The running signer daemon encrypts restored keys into the target keystore. For
normal restore, credentials immediately operate under the destination's
current policy and configuration. Use ` + "`--replace-existing`" + ` only when
you explicitly intend to replace conflicting destination credentials. For
replacement-keystore rescue when no identity directory exists, use
` + "`apstore rebuild /path/to/this/backup.tar.gz`" + `, adding
` + "`--role cosigner`" + ` when rebuilding a cosigner store; rebuild verifies
that the requested destination role matches the archive's authenticated source role.

### Manual Decryption

If you need to decrypt manually, use the Argon2id and AES-256-GCM parameters documented above. Most languages have libraries for both (e.g., Python ` + "`argon2-cffi`" + ` + ` + "`cryptography`" + `, Go ` + "`golang.org/x/crypto/argon2`" + ` + ` + "`crypto/aes`" + `).

## Security Notes

- **Keep this backup secure**: These files contain your private keys and,
  for a cosigner, the tokens of its external sources
- **Remember your export passphrase**: Without it, the keys cannot be decrypted
- **Store offline**: Consider keeping backups on offline media (USB drives, etc.)
- **Multiple copies**: Keep backups in multiple secure locations

---
*Backup created by APlane*
`

// WriteReadme writes the README.md file to the backup directory
func WriteReadme(destDir string) error {
	readmePath := filepath.Join(destDir, "README.md")
	// #nosec G306 - README files are meant to be world-readable
	if err := os.WriteFile(readmePath, []byte(ReadmeContent), 0644); err != nil {
		return fmt.Errorf("failed to write README.md: %w", err)
	}
	return nil
}
