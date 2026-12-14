// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package main implements a static analyzer that checks for proper zeroing of key material.
//
// This analyzer scans for functions that handle private key bytes and verifies
// they call ZeroBytes or ZeroKey before returning.
package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Patterns that indicate key material is being handled
var keyPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)privatekey`),
	regexp.MustCompile(`(?i)privkey`),
	regexp.MustCompile(`(?i)secretkey`),
	regexp.MustCompile(`(?i)privatematerial`),
	regexp.MustCompile(`(?i)\.PrivateKey`),
}

// Patterns that indicate proper zeroing
var zeroPatterns = []*regexp.Regexp{
	regexp.MustCompile(`ZeroBytes`),
	regexp.MustCompile(`ZeroKey`),
	regexp.MustCompile(`util\.Zero`),
	regexp.MustCompile(`\.Zero\(\)`),
}

// Directories to scan (relative to repo root)
var targetDirs = []string{
	"internal/signing",
	"internal/crypto",
	// The rekey-to list's seed derives from the spending key; the lsig
	// exemptions below rely on this package zeroing it.
	"internal/rekeylist",
	"lsig",
	// The ZeroSignal plugin holds its payer's seed (its own module).
	"plugins/zerosignal",
}

// Files/patterns to skip
var skipPatterns = []string{
	"_test.go",
	"testdata",
}

// Functions that are exempt from zeroing requirements.
// These follow ownership patterns where the caller is responsible for zeroing:
// - SignMessage: receives key material as parameter, caller calls ZeroKey when done
// - AuthorizeTransaction: receives the same caller-owned KeyMaterial lifecycle
// - GenerateKeypair/GenerateKey: returns key material to caller, caller must zero
// - PrivateKeySize/etc: size constants, not actual key material
// - Sign (wrapper): delegates to implementation that handles zeroing
var exemptFunctions = map[string]string{
	"SignMessage":            "key passed as parameter - caller owns lifecycle via ZeroKey()",
	"AuthorizeTransaction":   "key passed as parameter - caller owns lifecycle via ZeroKey()",
	"GenerateKeypair":        "returns keys to caller - caller responsible for zeroing",
	"GenerateKey":            "returns keys to caller - caller responsible for zeroing",
	"LoadKeyMaterial":        "returns keys to caller - caller responsible for zeroing via ZeroKey()",
	"SignWithRawKey":         "key passed as parameter - caller owns lifecycle",
	"SignTransactionWithKey": "key passed as parameter - caller owns lifecycle; the in-memory signer only aliases it",
	"PrivateKeySize":         "returns size constant, not actual key material",
	"Sign":                   "wrapper delegates to implementation with proper zeroing",
	"splitPrivateKey":        "returns slices of caller-owned buffer, no new allocation to zero",
	"splitPublicKey":         "returns slices of caller-owned buffer, no key material",
	"ValidateKeyPair":        "validates caller-owned key material without retaining it",
	"validateExactPayload":   "validates caller-owned payload material without retaining it",
	"validateRegisteredPair": "delegates validation of caller-owned key material",
	"PrepareRekeyList":       "reads caller-owned key material to derive a rekey-to list's root; rekeylist zeroes the seed and list",
	"RekeyListFor":           "returns a rekey-to list the caller zeroes; the key stays caller-owned",
	"SeedFromSpendingKey":    "returns the derived seed to the caller, who zeroes it; the key stays caller-owned",
}

type finding struct {
	file     string
	line     int
	content  string
	funcName string
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: keyzero <repo-root>")
		os.Exit(1)
	}

	root := os.Args[1]
	var findings []finding
	var filesChecked int

	for _, dir := range targetDirs {
		dirPath := filepath.Join(root, dir)
		if _, err := os.Stat(dirPath); os.IsNotExist(err) {
			continue
		}

		err := filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}

			if info.IsDir() {
				return nil
			}

			if !strings.HasSuffix(path, ".go") {
				return nil
			}

			for _, skip := range skipPatterns {
				if strings.Contains(path, skip) {
					return nil
				}
			}

			filesChecked++
			fileFindings := checkFile(path)
			findings = append(findings, fileFindings...)
			return nil
		})

		if err != nil {
			fmt.Fprintf(os.Stderr, "Error walking %s: %v\n", dir, err)
		}
	}

	// Report results
	fmt.Printf("Key Zeroing Analysis\n")
	fmt.Printf("====================\n")
	fmt.Printf("Files checked: %d\n\n", filesChecked)

	if len(findings) == 0 {
		fmt.Println("No issues found.")
		os.Exit(0)
	}

	fmt.Printf("Potential issues: %d\n\n", len(findings))
	for _, f := range findings {
		fmt.Printf("%s:%d\n", f.file, f.line)
		fmt.Printf("  Function: %s\n", f.funcName)
		fmt.Printf("  Line: %s\n", strings.TrimSpace(f.content))
		fmt.Printf("  Issue: Key material referenced but no ZeroBytes/ZeroKey in function\n\n")
	}

	os.Exit(1)
}

func checkFile(path string) []finding {
	var findings []finding

	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = file.Close() }()

	var lines []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}

	// Find functions that reference key material
	inFunc := false
	funcStart := 0
	funcName := ""
	braceCount := 0
	hasKeyRef := false
	hasZero := false
	keyRefLine := 0
	keyRefContent := ""

	funcPattern := regexp.MustCompile(`^func\s+(\([^)]+\)\s+)?(\w+)`)
	state := lexCode

	for i, line := range lines {
		lineNum := i + 1
		// Match only code: a commented-out zeroing call must not count, and a
		// comment or string must not hide or invent a key reference or brace.
		var code string
		code, state = codeOnly(line, state)

		// Track function boundaries
		if match := funcPattern.FindStringSubmatch(line); match != nil {
			// If we were in a function, check it
			if inFunc && hasKeyRef && !hasZero {
				// Check if function is exempt (ownership passed to caller)
				if _, exempt := exemptFunctions[funcName]; !exempt {
					findings = append(findings, finding{
						file:     path,
						line:     keyRefLine,
						content:  keyRefContent,
						funcName: funcName,
					})
				}
			}

			// Start new function
			inFunc = true
			funcStart = lineNum
			funcName = match[2]
			braceCount = 0
			hasKeyRef = false
			hasZero = false
		}

		if !inFunc {
			continue
		}
		braceCount += strings.Count(code, "{") - strings.Count(code, "}")

		// Check for key material references
		for _, pat := range keyPatterns {
			if pat.MatchString(code) {
				// Skip type declarations and struct definitions
				if !strings.Contains(code, "type ") {
					hasKeyRef = true
					keyRefLine = lineNum
					keyRefContent = line
				}
				break
			}
		}

		// Check for zeroing calls
		for _, pat := range zeroPatterns {
			if pat.MatchString(code) {
				hasZero = true
				break
			}
		}

		// Function ended
		if braceCount == 0 && funcStart != lineNum {
			if hasKeyRef && !hasZero {
				// Check if function is exempt (ownership passed to caller)
				if _, exempt := exemptFunctions[funcName]; !exempt {
					findings = append(findings, finding{
						file:     path,
						line:     keyRefLine,
						content:  keyRefContent,
						funcName: funcName,
					})
				}
			}
			inFunc = false
		}
	}

	return findings
}

// lexState is where a line starts: in code, or inside a /* */ comment or a
// raw string literal that an earlier line opened. Both span lines, and losing
// either would misread the lines that follow (a "/*" inside a raw string must
// not start a comment that hides real code).
type lexState int

const (
	lexCode lexState = iota
	lexBlockComment
	lexRawString
)

// codeOnly returns line with comments removed and string and rune literal
// contents blanked, given the state the line starts in, and returns the state
// it ends in.
func codeOnly(line string, state lexState) (string, lexState) {
	var out strings.Builder
	runes := []rune(line)
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		next := rune(0)
		if i+1 < len(runes) {
			next = runes[i+1]
		}
		switch {
		case state == lexBlockComment:
			if ch == '*' && next == '/' {
				state = lexCode
				i++
			}
		case state == lexRawString:
			if ch == '`' {
				state = lexCode
				out.WriteRune(' ')
			}
		case ch == '/' && next == '/':
			return out.String(), lexCode
		case ch == '/' && next == '*':
			state = lexBlockComment
			i++
		case ch == '`':
			state = lexRawString
		case ch == '"' || ch == '\'':
			quote := ch
			for i++; i < len(runes) && runes[i] != quote; i++ {
				if runes[i] == '\\' {
					i++
				}
			}
			out.WriteRune(' ')
		default:
			out.WriteRune(ch)
		}
	}
	return out.String(), state
}
