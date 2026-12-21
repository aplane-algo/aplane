// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/sshtunnel"
)

// initAgent makes a credential directory under a fresh temp dir and opens
// it.
func initAgent(t *testing.T) (*Agent, InitResult) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "agent")
	result, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	agent, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return agent, result
}

// requirePublicKeyFile requires id_ed25519.pub to be key's public half,
// readable by all.
func requirePublicKeyFile(t *testing.T, dir, key string) {
	t.Helper()
	path := filepath.Join(dir, publicKeyFile)
	if pub, err := os.ReadFile(path); err != nil || string(pub) != key+"\n" {
		t.Fatalf("%s = %q, %v; want %q", publicKeyFile, pub, err, key)
	}
	requireMode(t, path, 0o644)
}

func requireMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s has mode %04o, want %04o", path, got, want)
	}
}

func TestInitCreatesThePrivateDirectoryAndKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "agent")
	result, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !result.Created || result.Narrowed || result.PublicKeyReplaced {
		t.Fatalf("Init() = %+v, want a created identity in %s", result, dir)
	}
	requireMode(t, dir, 0o700)
	requireMode(t, filepath.Join(dir, identityFile), 0o600)
	public, err := sshtunnel.ReadIdentityPublicKey(filepath.Join(dir, identityFile))
	if err != nil {
		t.Fatal(err)
	}
	if result.Fingerprint != public.Fingerprint || result.PublicKey != public.AuthorizedKey {
		t.Fatalf("Init() reports %s %s, the key file holds %s %s",
			result.Fingerprint, result.PublicKey, public.Fingerprint, public.AuthorizedKey)
	}
	requirePublicKeyFile(t, dir, public.AuthorizedKey)
	if !strings.HasPrefix(result.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("public key %q is not Ed25519", result.PublicKey)
	}
}

// A second init finds the key and changes nothing: the key may be enrolled.
func TestInitKeepsAnExistingKey(t *testing.T) {
	agent, first := initAgent(t)
	keyBefore, err := os.ReadFile(agent.path(identityFile))
	if err != nil {
		t.Fatal(err)
	}
	second, err := Init(agent.dir)
	if err != nil {
		t.Fatalf("second Init: %v", err)
	}
	if second.Created || second.Narrowed || second.PublicKeyReplaced || second.Fingerprint != first.Fingerprint {
		t.Fatalf("second Init() = %+v, want the first key %s found again", second, first.Fingerprint)
	}
	keyAfter, err := os.ReadFile(agent.path(identityFile))
	if err != nil || !bytes.Equal(keyBefore, keyAfter) {
		t.Fatalf("the key file changed: %v", err)
	}
}

// id_ed25519.pub, the file the operator hands on, is written from the key
// on every init: it never names another key.
func TestInitWritesThePublicKeyFileFromTheKey(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		agent, first := initAgent(t)
		if err := os.Remove(agent.path(publicKeyFile)); err != nil {
			t.Fatal(err)
		}
		result, err := Init(agent.dir)
		if err != nil || result.PublicKeyReplaced {
			t.Fatalf("Init() = %+v, %v; want the file written, nothing replaced", result, err)
		}
		requirePublicKeyFile(t, agent.dir, first.PublicKey)
	})
	t.Run("after the key is replaced", func(t *testing.T) {
		agent, first := initAgent(t)
		if err := os.Remove(agent.path(identityFile)); err != nil {
			t.Fatal(err)
		}
		second, err := Init(agent.dir)
		if err != nil || !second.Created || second.Fingerprint == first.Fingerprint || !second.PublicKeyReplaced {
			t.Fatalf("Init() = %+v, %v; want a new key and the old public key replaced", second, err)
		}
		requirePublicKeyFile(t, agent.dir, second.PublicKey)
	})
	t.Run("planted while the directory was open", func(t *testing.T) {
		agent, first := initAgent(t)
		if err := os.Chmod(agent.dir, 0o777); err != nil {
			t.Fatal(err)
		}
		planted := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlanted planted\n"
		if err := os.Remove(agent.path(publicKeyFile)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(agent.path(publicKeyFile), []byte(planted), 0o666); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(agent.path(publicKeyFile), 0o666); err != nil {
			t.Fatal(err)
		}
		result, err := Init(agent.dir)
		if err != nil || !result.Narrowed || !result.PublicKeyReplaced || result.Fingerprint != first.Fingerprint {
			t.Fatalf("Init() = %+v, %v; want the directory narrowed and the planted file replaced", result, err)
		}
		requirePublicKeyFile(t, agent.dir, first.PublicKey)
	})
	t.Run("narrower mode", func(t *testing.T) {
		agent, first := initAgent(t)
		if err := os.Chmod(agent.path(publicKeyFile), 0o600); err != nil {
			t.Fatal(err)
		}
		if result, err := Init(agent.dir); err != nil || result.PublicKeyReplaced {
			t.Fatalf("Init() = %+v, %v; want the same content kept", result, err)
		}
		requirePublicKeyFile(t, agent.dir, first.PublicKey)
	})
	t.Run("symlink", func(t *testing.T) {
		agent, _ := initAgent(t)
		target := filepath.Join(t.TempDir(), "target")
		if err := os.WriteFile(target, []byte("other\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(agent.path(publicKeyFile)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, agent.path(publicKeyFile)); err != nil {
			t.Fatal(err)
		}
		if _, err := Init(agent.dir); !errors.Is(err, ErrUnsafeCredentials) {
			t.Fatalf("Init(symlinked %s) error = %v, want ErrUnsafeCredentials", publicKeyFile, err)
		}
		if data, _ := os.ReadFile(target); string(data) != "other\n" {
			t.Fatalf("Init wrote through the symlink: %q", data)
		}
	})
}

// Init is the one command that accepts a directory open to others, and it
// narrows the directory, saying so.
func TestInitNarrowsAnOpenDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agent")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	result, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !result.Narrowed || result.PreviousMode != 0o755 || !result.Created {
		t.Fatalf("Init() = %+v, want the directory narrowed from 0755", result)
	}
	requireMode(t, dir, 0o700)
}

// The narrowing is done before init looks at the key, so it is reported
// even when init then refuses the key.
func TestInitReportsTheNarrowingWhenItThenFails(t *testing.T) {
	agent, _ := initAgent(t)
	if err := os.Chmod(agent.dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(agent.path(identityFile), 0o640); err != nil {
		t.Fatal(err)
	}
	result, err := Init(agent.dir)
	if !errors.Is(err, ErrUnsafeCredentials) || !result.Narrowed || result.PreviousMode != 0o777 {
		t.Fatalf("Init() = %+v, %v; want the key refused and the narrowing from 0777 reported", result, err)
	}
	requireMode(t, agent.dir, 0o700)
}

// Init narrows an open directory but not an open key: another user may have
// read the key already, so it is refused, never kept or replaced.
func TestInitRefusesAnOpenKey(t *testing.T) {
	agent, _ := initAgent(t)
	if err := os.Chmod(agent.path(identityFile), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(agent.dir); !errors.Is(err, ErrUnsafeCredentials) {
		t.Fatalf("Init(open key) error = %v, want ErrUnsafeCredentials", err)
	}
	requireMode(t, agent.path(identityFile), 0o640)
}

func TestInitRefusesSymlinks(t *testing.T) {
	t.Run("directory", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(root, "agent")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := Init(link); !errors.Is(err, ErrUnsafeCredentials) {
			t.Fatalf("Init(symlink) error = %v, want ErrUnsafeCredentials", err)
		}
		if entries, _ := os.ReadDir(target); len(entries) != 0 {
			t.Fatalf("Init wrote %d files through the symlink", len(entries))
		}
		// Lstat follows a symlink named with a trailing slash.
		if _, err := Init(link + string(filepath.Separator)); !errors.Is(err, ErrUnsafeCredentials) {
			t.Fatalf("Init(symlink/) error = %v, want ErrUnsafeCredentials", err)
		}
		if entries, _ := os.ReadDir(target); len(entries) != 0 {
			t.Fatalf("Init wrote %d files through the symlink", len(entries))
		}
	})
	t.Run("key", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "agent")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(dir, identityFile)); err != nil {
			t.Fatal(err)
		}
		if _, err := Init(dir); !errors.Is(err, ErrUnsafeCredentials) {
			t.Fatalf("Init(symlinked key) error = %v, want ErrUnsafeCredentials", err)
		}
		if _, err := os.Lstat(filepath.Join(root, "elsewhere")); !os.IsNotExist(err) {
			t.Fatalf("Init wrote a key through the symlink: %v", err)
		}
	})
}

func TestOpenRefusesMissingCredentials(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "agent")
	if _, err := Open(missing); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("Open(missing dir) error = %v, want ErrNoCredentials", err)
	}
	if err := os.Mkdir(missing, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(missing); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("Open(dir without a key) error = %v, want ErrNoCredentials", err)
	}
}

// Every command but init refuses a credential directory, or a file in it,
// that another user could read or replace, or that is a symlink.
func TestOpenRefusesUnsafeCredentials(t *testing.T) {
	for _, mode := range []os.FileMode{0o750, 0o740, 0o705, 0o704, 0o770, 0o701, 0o710, 0o777} {
		t.Run("directory "+mode.String(), func(t *testing.T) {
			agent, _ := initAgent(t)
			if err := os.Chmod(agent.dir, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(agent.dir); !errors.Is(err, ErrUnsafeCredentials) {
				t.Fatalf("Open(mode %04o) error = %v, want ErrUnsafeCredentials", mode, err)
			}
		})
	}
	t.Run("directory symlink", func(t *testing.T) {
		agent, _ := initAgent(t)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(agent.dir, link); err != nil {
			t.Fatal(err)
		}
		// Lstat follows a symlink named with a trailing slash.
		for _, path := range []string{link, link + string(filepath.Separator)} {
			if _, err := Open(path); !errors.Is(err, ErrUnsafeCredentials) {
				t.Fatalf("Open(%s) error = %v, want ErrUnsafeCredentials", path, err)
			}
		}
	})
	t.Run("regular file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "agent")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path); !errors.Is(err, ErrUnsafeCredentials) {
			t.Fatalf("Open(regular file) error = %v, want ErrUnsafeCredentials", err)
		}
	})
	for _, name := range []string{identityFile, knownHostsFile, nodesFile} {
		// Any group or other bit, execute included, refuses a file.
		for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o610, 0o601} {
			t.Run(name+" "+mode.String(), func(t *testing.T) {
				agent, _ := initAgent(t)
				path := agent.path(name)
				if name != identityFile {
					if err := os.WriteFile(path, nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
				if _, err := Open(agent.dir); !errors.Is(err, ErrUnsafeCredentials) {
					t.Fatalf("Open(%s %04o) error = %v, want ErrUnsafeCredentials", name, mode, err)
				}
			})
		}
		t.Run(name+" symlink", func(t *testing.T) {
			agent, _ := initAgent(t)
			path := agent.path(name)
			target := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(target, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(path)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(agent.dir); !errors.Is(err, ErrUnsafeCredentials) {
				t.Fatalf("Open(symlinked %s) error = %v, want ErrUnsafeCredentials", name, err)
			}
		})
	}
	t.Run("known_hosts directory", func(t *testing.T) {
		agent, _ := initAgent(t)
		if err := os.Mkdir(agent.path(knownHostsFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(agent.dir); !errors.Is(err, ErrUnsafeCredentials) {
			t.Fatalf("Open(known_hosts directory) error = %v, want ErrUnsafeCredentials", err)
		}
	})
}
