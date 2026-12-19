// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package falcon1024_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	sdktypes "github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/lsig/falcon1024"
	"github.com/aplane-algo/aplane/lsig/falcon1024/family"
	"github.com/aplane-algo/aplane/lsig/falcon1024/signerops"
	v1 "github.com/aplane-algo/aplane/lsig/falcon1024/v1"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

// offCurveCompiler answers algod's TEAL compile with a program derived from
// the source, ending in the first counter byte that puts its address off the
// curve, as algod's auto-salting assembler does.
type offCurveCompiler struct{}

func (offCurveCompiler) RoundTrip(req *http.Request) (*http.Response, error) {
	reply := func(status int, body string) *http.Response {
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}
	}
	teal, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(teal)
	program := append(append([]byte{13}, sum[:]...), 0)
	for counter := 0; counter < 256; counter++ {
		program[len(program)-1] = byte(counter)
		address := crypto.LogicSigAddress(sdktypes.LogicSig{Logic: program})
		if !lsigsalt.IsOnCurve(address) {
			return reply(http.StatusOK, `{"result":"`+base64.StdEncoding.EncodeToString(program)+`","hash":"`+address.String()+`"}`), nil
		}
	}
	return reply(http.StatusBadRequest, `{"message":"no off-curve counter"}`), nil
}

// falconLayers returns the bare Falcon v1 provider and the plain host the
// family registers, both without an algod client.
func falconLayers(t *testing.T) (bare, host plainhost.Plain) {
	t.Helper()
	falcon1024.RegisterClient()
	registered, ok := lsigprovider.Get(family.KeyTypeV1).(*plainhost.Provider)
	if !ok {
		t.Fatalf("lsigprovider.Get(%q) = %T, want *plainhost.Provider", family.KeyTypeV1, lsigprovider.Get(family.KeyTypeV1))
	}
	registered.SetAlgodClient(nil)
	t.Cleanup(func() { registered.SetAlgodClient(nil) })
	return v1.NewProvider(), registered
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

const (
	keySize1792   = "invalid public key size: expected 1793, got 1792"
	keySize0      = "invalid public key size: expected 1793, got 0"
	noAlgod       = "algod client not set: call SetAlgodClient before DeriveLsig"
	bareUnknown   = `unknown parameter: "unknown"`
	bareOverlay   = `unknown parameter: "rekey_authority"`
	hostUnknown   = `unknown parameter "unknown"`
	inTEAL        = "failed to generate TEAL: "
	undeclaredArg = "unknown arg: extra"
)

// TestFalconV1InputsAtEachLayer pins which layer accepts or refuses each
// input: the bare Falcon v1 provider, and the plain host the family registers
// over it. An empty want is acceptance. The host answers a request with no
// parameters through the bare provider, and an overlay through its own
// composer. Both check for an algod client first and refuse undeclared
// runtime arguments. The bare provider takes no parameters, so it refuses an
// overlay the host accepts, and the host words an unknown parameter its own
// way.
func TestFalconV1InputsAtEachLayer(t *testing.T) {
	bare, host := falconLayers(t)
	publicKey, _, err := signerops.New().GenerateKeypair(make([]byte, 64))
	if err != nil {
		t.Fatal(err)
	}
	short := publicKey[:len(publicKey)-1]
	unknown := map[string]string{"unknown": "x"}
	overlay := map[string]string{boundary.ParameterRekeyAuthority: boundary.RekeyRefused}
	client, err := algod.MakeClientWithTransport("http://falcon-layers-algod", "", nil, offCurveCompiler{})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("ValidateCreationParams", func(t *testing.T) {
		for _, c := range []struct {
			name       string
			params     map[string]string
			bare, host string
		}{
			{"nil", nil, "", ""},
			{"empty", map[string]string{}, "", ""},
			{"unknown", unknown, bareUnknown, hostUnknown},
			{"overlay", overlay, bareOverlay, ""},
		} {
			if got := errText(bare.ValidateCreationParams(c.params)); got != c.bare {
				t.Errorf("bare %s: error %q, want %q", c.name, got, c.bare)
			}
			if got := errText(host.ValidateCreationParams(c.params)); got != c.host {
				t.Errorf("host %s: error %q, want %q", c.name, got, c.host)
			}
		}
	})

	t.Run("GenerateTEAL", func(t *testing.T) {
		plainTEAL, err := bare.GenerateTEAL(publicKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			name       string
			key        []byte
			params     map[string]string
			bare, host string
			// hostOverlay is set where the host compiles an overlay, not
			// the plain program.
			hostOverlay bool
		}{
			{"nil", publicKey, nil, "", "", false},
			{"empty", publicKey, map[string]string{}, "", "", false},
			{"unknown", publicKey, unknown, bareUnknown, hostUnknown, false},
			{"overlay", publicKey, overlay, bareOverlay, "", true},
			{"short key", short, nil, keySize1792, keySize1792, false},
			{"empty key", nil, nil, keySize0, keySize0, false},
			{"short key with overlay", short, overlay, bareOverlay, keySize1792, false},
		} {
			for _, layer := range []struct {
				name    string
				p       plainhost.Plain
				want    string
				overlay bool
			}{{"bare", bare, c.bare, false}, {"host", host, c.host, c.hostOverlay}} {
				teal, err := layer.p.GenerateTEAL(c.key, c.params)
				if got := errText(err); got != layer.want {
					t.Errorf("%s %s: error %q, want %q", layer.name, c.name, got, layer.want)
					continue
				}
				if err == nil && (teal == plainTEAL) == layer.overlay {
					t.Errorf("%s %s: compiled the plain program = %v, want %v", layer.name, c.name, teal == plainTEAL, !layer.overlay)
				}
			}
		}
	})

	t.Run("Derive", func(t *testing.T) {
		var plainAddress string
		for _, c := range []struct {
			name        string
			withAlgod   bool
			key         []byte
			params      map[string]string
			bare, host  string
			hostOverlay bool
		}{
			{"nil", true, publicKey, nil, "", "", false},
			{"empty", true, publicKey, map[string]string{}, "", "", false},
			{"unknown", true, publicKey, unknown, inTEAL + bareUnknown, hostUnknown, false},
			{"overlay", true, publicKey, overlay, inTEAL + bareOverlay, "", true},
			{"short key", true, short, nil, inTEAL + keySize1792, inTEAL + keySize1792, false},
			{"empty key", true, nil, nil, inTEAL + keySize0, inTEAL + keySize0, false},
			{"short key with overlay", true, short, overlay, inTEAL + bareOverlay, inTEAL + keySize1792, false},
			{"no algod", false, publicKey, nil, noAlgod, noAlgod, false},
			{"no algod with overlay", false, publicKey, overlay, noAlgod, noAlgod, false},
			{"no algod, short key", false, short, nil, noAlgod, noAlgod, false},
			{"no algod, short key with overlay", false, short, overlay, noAlgod, noAlgod, false},
		} {
			for _, layer := range []struct {
				name    string
				p       plainhost.Plain
				want    string
				overlay bool
			}{{"bare", bare, c.bare, false}, {"host", host, c.host, c.hostOverlay}} {
				if c.withAlgod {
					layer.p.SetAlgodClient(client)
				} else {
					layer.p.SetAlgodClient(nil)
				}
				salted, err := layer.p.DeriveLsigWithSalt(context.Background(), c.key, c.params)
				if got := errText(err); got != layer.want {
					t.Errorf("%s %s: DeriveLsigWithSalt error %q, want %q", layer.name, c.name, got, layer.want)
					continue
				}
				bytecode, address, err := layer.p.DeriveLsig(context.Background(), c.key, c.params)
				if got := errText(err); got != layer.want {
					t.Errorf("%s %s: DeriveLsig error %q, want %q", layer.name, c.name, got, layer.want)
					continue
				}
				if err != nil {
					continue
				}
				if address != salted.Address.String() || !bytes.Equal(bytecode, salted.Bytecode) || !salted.CompilerAutoSalted {
					t.Errorf("%s %s: DeriveLsig and DeriveLsigWithSalt disagree", layer.name, c.name)
				}
				if plainAddress == "" {
					plainAddress = address
				}
				if (address == plainAddress) == layer.overlay {
					t.Errorf("%s %s: derived the plain address = %v, want %v", layer.name, c.name, address == plainAddress, !layer.overlay)
				}
			}
		}
	})

	t.Run("BuildArgs", func(t *testing.T) {
		const (
			oversized = "signature is 1424 bytes, over the 1423-byte Falcon-1024 maximum"
			missing   = "signature is required for DSA LogicSig"
		)
		for _, c := range []struct {
			name        string
			size        int
			runtimeArgs map[string][]byte
			want        string
		}{
			{"maximum", family.MaxSignatureSize, nil, ""},
			{"one byte", 1, nil, ""},
			{"oversized", family.MaxSignatureSize + 1, nil, oversized},
			{"empty", 0, nil, missing},
			{"empty runtime args", family.MaxSignatureSize, map[string][]byte{}, ""},
			// Falcon v1 declares no runtime arguments and refuses one it is
			// given.
			{"undeclared runtime arg", family.MaxSignatureSize, map[string][]byte{"extra": {1}}, undeclaredArg},
		} {
			signature := bytes.Repeat([]byte{0x5a}, c.size)
			for _, layer := range []struct {
				name string
				p    plainhost.Plain
			}{{"bare", bare}, {"host", host}} {
				args, err := layer.p.BuildArgs(signature, c.runtimeArgs)
				if got := errText(err); got != c.want {
					t.Errorf("%s %s: error %q, want %q", layer.name, c.name, got, c.want)
					continue
				}
				if err == nil && (len(args) != 1 || !bytes.Equal(args[0], signature)) {
					t.Errorf("%s %s: args = %d entries, want the signature alone", layer.name, c.name, len(args))
				}
			}
		}
	})
}
