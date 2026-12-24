// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package config

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/aplane-algo/aplane/internal/endpointrefs"
)

const (
	ClientEndpointsFile       = "endpoints.yaml"
	DefaultClientEndpointName = "primary"

	ClientEndpointRoleSigner   = "signer"
	ClientEndpointRoleCosigner = "cosigner"
	// ClientEndpointRoleOtherSigner is a further signer, such as one that
	// holds a recovery key: a network file names it as any node, and connect
	// reaches it only by its alias.
	ClientEndpointRoleOtherSigner = "other-signer"

	ClientEndpointSchemaVersion = 2
	MaxClientCosignerEndpoints  = 12
)

// ClientEndpointRegistry stores client-local signer endpoint profiles loaded
// from endpoints.yaml.
type ClientEndpointRegistry struct {
	SchemaVersion int                             `yaml:"schema_version"`
	Endpoints     map[string]ClientEndpointConfig `yaml:"endpoints,omitempty"`
}

// ClientEndpointConfig describes one signer endpoint connection profile.
type ClientEndpointConfig struct {
	// Role declares how apshell may use this endpoint. A client has at most one
	// signer endpoint, its default, and any number of other signers.
	Role           string `yaml:"role"`
	URL            string `yaml:"url" description:"Endpoint URL: ssh://host[:port]"`
	IdentityFile   string `yaml:"identity_file,omitempty" description:"SSH private key path; the enrolled client key"`
	KnownHostsPath string `yaml:"known_hosts_path,omitempty" description:"known_hosts path pinning the node's host key"`
}

// ClientEndpointSSH contains runtime SSH transport settings resolved from one
// endpoint profile.
type ClientEndpointSSH struct {
	Host           string
	Port           int
	IdentityFile   string
	KnownHostsPath string
}

func GetClientEndpointsPath(dataDir string) string {
	if dataDir == "" {
		return ""
	}
	return filepath.Join(dataDir, ClientEndpointsFile)
}

// LoadClientEndpointRegistry loads endpoints.yaml for use: it is the stored
// registry with each endpoint's SSH paths defaulted and resolved against
// dataDir. Client signer routing lives only in endpoints.yaml; config.yaml
// ssh settings are not a fallback.
func LoadClientEndpointRegistry(dataDir string) (ClientEndpointRegistry, error) {
	if dataDir == "" {
		return emptyClientEndpointRegistry(), nil
	}
	registry, err := LoadStoredClientEndpointRegistry(dataDir)
	if err != nil {
		return ClientEndpointRegistry{}, err
	}
	for alias, endpoint := range registry.Endpoints {
		if endpoint.IdentityFile == "" {
			endpoint.IdentityFile = ".ssh/id_ed25519"
		}
		if endpoint.KnownHostsPath == "" {
			endpoint.KnownHostsPath = ".ssh/known_hosts"
		}
		endpoint.IdentityFile = ResolvePath(endpoint.IdentityFile, dataDir)
		endpoint.KnownHostsPath = ResolvePath(endpoint.KnownHostsPath, dataDir)
		registry.Endpoints[alias] = endpoint
	}
	return registry, nil
}

func emptyClientEndpointRegistry() ClientEndpointRegistry {
	return ClientEndpointRegistry{
		SchemaVersion: ClientEndpointSchemaVersion,
		Endpoints:     map[string]ClientEndpointConfig{},
	}
}

func ValidateClientEndpointAlias(alias string) error {
	if alias == "" {
		return fmt.Errorf("alias is required")
	}
	for _, r := range alias {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-' {
			if r <= 127 {
				continue
			}
		}
		return fmt.Errorf("alias %q must contain only ASCII letters, digits, '.', '_', or '-'", alias)
	}
	return nil
}

func ValidateClientEndpointRole(role string) error {
	switch strings.TrimSpace(role) {
	case ClientEndpointRoleSigner, ClientEndpointRoleOtherSigner, ClientEndpointRoleCosigner:
		return nil
	case "":
		return fmt.Errorf("role is required (expected %q, %q or %q)", ClientEndpointRoleSigner, ClientEndpointRoleOtherSigner, ClientEndpointRoleCosigner)
	default:
		return fmt.Errorf("unsupported role %q (expected %q, %q or %q)", role, ClientEndpointRoleSigner, ClientEndpointRoleOtherSigner, ClientEndpointRoleCosigner)
	}
}

// ClientEndpointSSHHostPort returns the SSH host and port of an endpoint,
// the port defaulting to DefaultSSHPort.
func ClientEndpointSSHHostPort(endpoint ClientEndpointConfig) (string, int, error) {
	host, port, err := endpointrefs.ParseURL(endpoint.URL)
	if err != nil {
		return "", 0, fmt.Errorf("endpoint URL %q: %w", endpoint.URL, err)
	}
	if port == 0 {
		port = DefaultSSHPort
	}
	return host, port, nil
}

// ResolveClientEndpointSSH resolves the complete SSH transport for an endpoint.
func ResolveClientEndpointSSH(endpoint ClientEndpointConfig) (ClientEndpointSSH, error) {
	host, port, err := ClientEndpointSSHHostPort(endpoint)
	if err != nil {
		return ClientEndpointSSH{}, err
	}
	return ClientEndpointSSH{
		Host:           host,
		Port:           port,
		IdentityFile:   endpoint.IdentityFile,
		KnownHostsPath: endpoint.KnownHostsPath,
	}, nil
}

func (r ClientEndpointRegistry) Clone() ClientEndpointRegistry {
	out := ClientEndpointRegistry{SchemaVersion: r.SchemaVersion}
	if len(r.Endpoints) > 0 {
		out.Endpoints = make(map[string]ClientEndpointConfig, len(r.Endpoints))
		for alias, endpoint := range r.Endpoints {
			out.Endpoints[alias] = endpoint
		}
	}
	return out
}

// SignerEndpoint returns the registry's signer endpoint, the one connect
// and enroll use when no alias is named. Loading and saving allow at most
// one.
func (r ClientEndpointRegistry) SignerEndpoint() (string, ClientEndpointConfig, bool) {
	for alias, endpoint := range r.Endpoints {
		if endpoint.Role == ClientEndpointRoleSigner {
			return alias, endpoint, true
		}
	}
	return "", ClientEndpointConfig{}, false
}

func (r ClientEndpointRegistry) Endpoint(alias string) (ClientEndpointConfig, bool) {
	endpoint, ok := r.Endpoints[alias]
	return endpoint, ok
}

func (c Config) ClientEndpointsOrDefault() ClientEndpointRegistry {
	if len(c.Endpoints.Endpoints) > 0 {
		return c.Endpoints.Clone()
	}
	return emptyClientEndpointRegistry()
}

// decodeClientEndpointRegistry reads endpoints.yaml, which must carry the
// current schema_version.
func decodeClientEndpointRegistry(data []byte) (ClientEndpointRegistry, error) {
	var registry ClientEndpointRegistry
	if err := UnmarshalKnownFields(data, &registry); err != nil {
		return ClientEndpointRegistry{}, err
	}
	if registry.SchemaVersion != ClientEndpointSchemaVersion {
		return ClientEndpointRegistry{}, fmt.Errorf("%s schema_version = %d, want %d", ClientEndpointsFile, registry.SchemaVersion, ClientEndpointSchemaVersion)
	}
	return registry, nil
}
