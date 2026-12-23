/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package falcon_test

import (
	"crypto"
	"encoding/asn1"
	"sync"
	"testing"

	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
	"github.com/stretchr/testify/require"
)

var expectedSets = []struct {
	ps                    falcon.ParameterSet
	name                  string
	oid                   asn1.ObjectIdentifier
	pkSize, skSize, sigSz int
	padded                bool
}{
	{falcon.Falcon512, "Falcon-512", asn1.ObjectIdentifier{1, 3, 9999, 3, 11}, 897, 1281, 752, false},
	{falcon.Falcon1024, "Falcon-1024", asn1.ObjectIdentifier{1, 3, 9999, 3, 14}, 1793, 2305, 1462, false},
	{falcon.FalconPadded512, "Falcon-padded-512", asn1.ObjectIdentifier{1, 3, 9999, 3, 16}, 897, 1281, 666, true},
	{falcon.FalconPadded1024, "Falcon-padded-1024", asn1.ObjectIdentifier{1, 3, 9999, 3, 19}, 1793, 2305, 1280, true},
}

func TestFalconParameterSets(t *testing.T) {
	require.Len(t, falcon.ParameterSets(), len(expectedSets))
	for i, want := range expectedSets {
		ps := falcon.ParameterSets()[i]
		require.Equal(t, want.name, ps.Name)
		require.True(t, want.oid.Equal(ps.OID), "%s OID %s", ps.Name, ps.OID)
		require.Equal(t, want.pkSize, ps.PublicKeySize())
		require.Equal(t, want.skSize, ps.PrivateKeySize())
		require.Equal(t, want.sigSz, ps.SignatureSize())
		require.Equal(t, want.padded, ps.Padded())

		byOID, err := falcon.ParameterSetByOID(want.oid)
		require.NoError(t, err)
		require.Equal(t, want.name, byOID.Name)
	}
	_, err := falcon.ParameterSetByOID(asn1.ObjectIdentifier{1, 3, 9999, 3, 12})
	require.Error(t, err)
}

func TestFalconSignVerify(t *testing.T) {
	msg := []byte("falcon sign and verify")
	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			sk, err := falcon.GenerateKey(ps)
			require.NoError(t, err)
			require.Len(t, sk.Bytes(), ps.PrivateKeySize())
			require.Len(t, sk.PublicKey().Bytes(), ps.PublicKeySize())

			sig, err := sk.Sign(nil, msg, nil)
			require.NoError(t, err)
			if ps.Padded() {
				require.Len(t, sig, ps.SignatureSize())
			} else {
				require.LessOrEqual(t, len(sig), ps.SignatureSize())
			}
			require.NoError(t, falcon.Verify(sk.PublicKey(), msg, sig))

			require.Error(t, falcon.Verify(sk.PublicKey(), []byte("another message"), sig))

			tampered := append([]byte{}, sig...)
			tampered[len(tampered)/2] ^= 0x01
			require.Error(t, falcon.Verify(sk.PublicKey(), msg, tampered))

			other, err := falcon.GenerateKey(ps)
			require.NoError(t, err)
			require.Error(t, falcon.Verify(other.PublicKey(), msg, sig))

			require.Error(t, falcon.Verify(sk.PublicKey(), msg, nil))
			require.Error(t, falcon.Verify(sk.PublicKey(), msg, make([]byte, ps.SignatureSize()+1)))
		})
	}
}

func TestFalconSignRejectsDigestOpts(t *testing.T) {
	sk, err := falcon.GenerateKey(falcon.Falcon512)
	require.NoError(t, err)
	_, err = sk.Sign(nil, []byte("digest"), crypto.SHA256)
	require.ErrorContains(t, err, "not a SHA-256 digest")
	_, err = sk.Sign(nil, []byte("message"), crypto.Hash(0))
	require.NoError(t, err)
}

// The padded and unpadded sets of a level share keys. Each signature is checked with the public
// key relabelled to the other set. The padded encoding is the compressed encoding followed by zero
// bytes. The unpadded verifier accepts every padded signature. The padded verifier accepts an
// unpadded signature only when its length is the padded size.
func TestFalconSignatureFormatsAcrossSets(t *testing.T) {
	msg := []byte("formats across sets")
	cases := []struct {
		signer, verifier falcon.ParameterSet
	}{
		{falcon.Falcon512, falcon.FalconPadded512},
		{falcon.FalconPadded512, falcon.Falcon512},
		{falcon.Falcon1024, falcon.FalconPadded1024},
		{falcon.FalconPadded1024, falcon.Falcon1024},
	}
	for _, c := range cases {
		t.Run(c.signer.Name+"->"+c.verifier.Name, func(t *testing.T) {
			sk, err := falcon.GenerateKey(c.signer)
			require.NoError(t, err)
			relabelled, err := falcon.ParsePublicKey(c.verifier, sk.PublicKey().Bytes())
			require.NoError(t, err)
			accepted := 0
			const rounds = 200
			for i := 0; i < rounds; i++ {
				sig, err := sk.Sign(nil, msg, nil)
				require.NoError(t, err)
				err = falcon.Verify(relabelled, msg, sig)
				if c.verifier.Padded() && len(sig) != c.verifier.SignatureSize() {
					require.Error(t, err, "%d-byte signature", len(sig))
					continue
				}
				require.NoError(t, err, "%d-byte signature", len(sig))
				accepted++
			}
			t.Logf("accepted %d of %d signatures", accepted, rounds)
		})
	}
}

func TestFalconNewPrivateKey(t *testing.T) {
	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			sk, err := falcon.GenerateKey(ps)
			require.NoError(t, err)
			other, err := falcon.GenerateKey(ps)
			require.NoError(t, err)

			loaded, err := falcon.NewPrivateKey(ps, sk.Bytes(), sk.PublicKey().Bytes())
			require.NoError(t, err)
			require.True(t, loaded.Equal(sk))
			require.True(t, loaded.PublicKey().Equal(sk.Public()))

			_, err = falcon.NewPrivateKey(ps, sk.Bytes(), other.PublicKey().Bytes())
			require.ErrorContains(t, err, "does not match")
			_, err = falcon.NewPrivateKey(ps, sk.Bytes()[1:], sk.PublicKey().Bytes())
			require.Error(t, err)
			_, err = falcon.NewPrivateKey(ps, sk.Bytes(), sk.PublicKey().Bytes()[1:])
			require.Error(t, err)

			require.False(t, sk.Equal(other))
			require.False(t, sk.PublicKey().Equal(other.PublicKey()))
		})
	}
}

func TestFalconConcurrentSignVerify(t *testing.T) {
	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			sk, err := falcon.GenerateKey(ps)
			require.NoError(t, err)
			var wg sync.WaitGroup
			errs := make(chan error, 64)
			for g := 0; g < 8; g++ {
				wg.Add(1)
				go func(g int) {
					defer wg.Done()
					for i := 0; i < 8; i++ {
						msg := []byte{byte(g), byte(i)}
						sig, err := sk.Sign(nil, msg, nil)
						if err == nil {
							err = falcon.Verify(sk.PublicKey(), msg, sig)
						}
						if err != nil {
							errs <- err
							return
						}
					}
				}(g)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				require.NoError(t, err)
			}
		})
	}
}
