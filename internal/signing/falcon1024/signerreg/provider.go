// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerreg

import (
	"fmt"
	"sync"

	"github.com/algorand/falcon"
	"github.com/algorand/go-algorand-sdk/v2/types"
	securecrypto "github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/signing"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	"github.com/aplane-algo/aplane/internal/signing/falcon1024/signerops"
)

type Provider struct{}

var _ signing.TransactionAuthorizer = (*Provider)(nil)

func (*Provider) RoutingFamily() string { return nativefalcon1024.KeyType }

func (p *Provider) LoadKeyMaterial(key signing.ProviderKey) (*signing.KeyMaterial, error) {
	if key.Type != nativefalcon1024.KeyType {
		return nil, fmt.Errorf("native Falcon-1024 provider cannot load key type %q", key.Type)
	}
	if len(key.PrivateKey) != falcon.PrivateKeySize {
		return nil, fmt.Errorf("native Falcon-1024 private key length %d, want %d", len(key.PrivateKey), falcon.PrivateKeySize)
	}
	privateKey := new(falcon.PrivateKey)
	copy(privateKey[:], key.PrivateKey)
	return &signing.KeyMaterial{Type: nativefalcon1024.KeyType, Value: privateKey}, nil
}

func (p *Provider) SignMessage(key *signing.KeyMaterial, message []byte) ([]byte, error) {
	if err := signing.ValidateKeyMaterial(key, nativefalcon1024.KeyType); err != nil {
		return nil, err
	}
	privateKey, ok := key.Value.(*falcon.PrivateKey)
	if !ok || privateKey == nil {
		return nil, fmt.Errorf("invalid native Falcon-1024 private key material")
	}
	signature, err := privateKey.SignCompressed(message)
	if err != nil {
		return nil, fmt.Errorf("sign with native Falcon-1024 key: %w", err)
	}
	return signature, nil
}

func (p *Provider) AuthorizeTransaction(key *signing.KeyMaterial, txn types.Transaction, authorizer types.Address) (types.SignedTxn, error) {
	if err := signing.ValidateKeyMaterial(key, nativefalcon1024.KeyType); err != nil {
		return types.SignedTxn{}, err
	}
	privateKey, ok := key.Value.(*falcon.PrivateKey)
	if !ok || privateKey == nil {
		return types.SignedTxn{}, fmt.Errorf("invalid native Falcon-1024 private key material")
	}
	if key.Category != keys.CategoryNativePQ {
		return types.SignedTxn{}, fmt.Errorf("native Falcon-1024 key category is %q, want native_pq", key.Category)
	}
	// Key files store no address salt; it follows from the public key.
	salt, _, err := keys.NativePQAddress(key.Type, key.PublicKey)
	if err != nil {
		return types.SignedTxn{}, fmt.Errorf("derive native Falcon-1024 address salt: %w", err)
	}
	return signerops.AuthorizeTransaction(privateKey, key.PublicKey, salt, txn, authorizer)
}

func (*Provider) ZeroKey(key *signing.KeyMaterial) {
	if key == nil {
		return
	}
	if privateKey, ok := key.Value.(*falcon.PrivateKey); ok && privateKey != nil {
		securecrypto.ZeroBytes(privateKey[:])
	}
	key.Type = ""
	key.Value = nil
}

var registerProviderOnce sync.Once

func RegisterProvider() {
	registerProviderOnce.Do(func() { signing.Register(&Provider{}) })
}
