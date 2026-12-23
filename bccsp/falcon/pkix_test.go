/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package falcon_test

import (
	"crypto/sha1"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"testing"

	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
	"github.com/stretchr/testify/require"
)

// algorithmIdentifiers are the DER AlgorithmIdentifier values, with parameters absent, for the
// oqs-provider OIDs 1.3.9999.3.11, .14, .16 and .19.
var algorithmIdentifiers = map[string]string{
	"Falcon-512":         "300706052bce0f030b",
	"Falcon-1024":        "300706052bce0f030e",
	"Falcon-padded-512":  "300706052bce0f0310",
	"Falcon-padded-1024": "300706052bce0f0313",
}

type testSPKI struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type testPKCS8 struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
	PublicKey  asn1.BitString `asn1:"optional,tag:1"`
}

func mustMarshal(t *testing.T, v any) []byte {
	der, err := asn1.Marshal(v)
	require.NoError(t, err)
	return der
}

func TestFalconAlgorithmIdentifier(t *testing.T) {
	for _, ps := range falcon.ParameterSets() {
		der, err := falcon.AlgorithmIdentifier(ps)
		require.NoError(t, err)
		require.Equal(t, algorithmIdentifiers[ps.Name], hex.EncodeToString(der), ps.Name)
	}
}

func TestFalconPKIXPublicKey(t *testing.T) {
	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			sk, err := falcon.GenerateKey(ps)
			require.NoError(t, err)
			der, err := falcon.MarshalPKIXPublicKey(sk.PublicKey())
			require.NoError(t, err)

			var spki testSPKI
			_, err = asn1.Unmarshal(der, &spki)
			require.NoError(t, err)
			require.Empty(t, spki.Algorithm.Parameters.FullBytes)
			require.Equal(t, sk.PublicKey().Bytes(), spki.PublicKey.Bytes)

			pk, err := falcon.ParsePKIXPublicKey(der)
			require.NoError(t, err)
			require.True(t, pk.Equal(sk.PublicKey()))

			_, err = falcon.ParsePKIXPublicKey(append(der, 0))
			require.ErrorContains(t, err, "Trailing data")

			withParams := spki
			withParams.Algorithm.Parameters = asn1.NullRawValue
			_, err = falcon.ParsePKIXPublicKey(mustMarshal(t, withParams))
			require.ErrorContains(t, err, "must not carry parameters")

			short := spki
			short.PublicKey = asn1.BitString{Bytes: spki.PublicKey.Bytes[1:], BitLength: (len(spki.PublicKey.Bytes) - 1) * 8}
			_, err = falcon.ParsePKIXPublicKey(mustMarshal(t, short))
			require.Error(t, err)

			partial := spki
			partial.PublicKey = asn1.BitString{Bytes: append([]byte{}, spki.PublicKey.Bytes...), BitLength: len(spki.PublicKey.Bytes)*8 - 1}
			partial.PublicKey.Bytes[len(partial.PublicKey.Bytes)-1] &^= 0x01
			_, err = falcon.ParsePKIXPublicKey(mustMarshal(t, partial))
			require.ErrorContains(t, err, "whole number of bytes")

			foreign := spki
			foreign.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 3, 101, 112}
			_, err = falcon.ParsePKIXPublicKey(mustMarshal(t, foreign))
			require.ErrorIs(t, err, falcon.ErrNotFalcon)
		})
	}
}

func TestFalconSubjectKeyID(t *testing.T) {
	sk, err := falcon.GenerateKey(falcon.Falcon512)
	require.NoError(t, err)
	sum := sha1.Sum(sk.PublicKey().Bytes())
	require.Equal(t, sum[:], falcon.SubjectKeyID(sk.PublicKey()))
}

func TestFalconPKCS8Layout(t *testing.T) {
	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			sk, err := falcon.GenerateKey(ps)
			require.NoError(t, err)
			der, err := falcon.MarshalPKCS8PrivateKey(sk)
			require.NoError(t, err)

			var key testPKCS8
			rest, err := asn1.Unmarshal(der, &key)
			require.NoError(t, err)
			require.Empty(t, rest)
			require.Equal(t, 0, key.Version)
			require.True(t, ps.OID.Equal(key.Algorithm.Algorithm))
			require.Empty(t, key.Algorithm.Parameters.FullBytes)
			require.Zero(t, key.PublicKey.BitLength)

			var inner []byte
			rest, err = asn1.Unmarshal(key.PrivateKey, &inner)
			require.NoError(t, err)
			require.Empty(t, rest)
			require.Equal(t, append(sk.Bytes(), sk.PublicKey().Bytes()...), inner)

			parsed, err := falcon.ParsePKCS8PrivateKey(der)
			require.NoError(t, err)
			require.True(t, parsed.Equal(sk))
		})
	}
}

func TestFalconPKCS8RFC5958Layout(t *testing.T) {
	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			sk, err := falcon.GenerateKey(ps)
			require.NoError(t, err)
			other, err := falcon.GenerateKey(ps)
			require.NoError(t, err)
			pub := sk.PublicKey().Bytes()

			v1 := testPKCS8{
				Version:    1,
				Algorithm:  pkix.AlgorithmIdentifier{Algorithm: ps.OID},
				PrivateKey: mustMarshal(t, sk.Bytes()),
				PublicKey:  asn1.BitString{Bytes: pub, BitLength: len(pub) * 8},
			}
			parsed, err := falcon.ParsePKCS8PrivateKey(mustMarshal(t, v1))
			require.NoError(t, err)
			require.True(t, parsed.Equal(sk))

			otherPub := other.PublicKey().Bytes()
			mismatch := v1
			mismatch.PublicKey = asn1.BitString{Bytes: otherPub, BitLength: len(otherPub) * 8}
			_, err = falcon.ParsePKCS8PrivateKey(mustMarshal(t, mismatch))
			require.ErrorContains(t, err, "does not match")
		})
	}
}

func TestFalconPKCS8Rejects(t *testing.T) {
	ps := falcon.Falcon512
	sk, err := falcon.GenerateKey(ps)
	require.NoError(t, err)
	secret, pub := sk.Bytes(), sk.PublicKey().Bytes()
	both := append(append([]byte{}, secret...), pub...)
	alg := pkix.AlgorithmIdentifier{Algorithm: ps.OID}
	pubField := asn1.BitString{Bytes: pub, BitLength: len(pub) * 8}

	good, err := falcon.MarshalPKCS8PrivateKey(sk)
	require.NoError(t, err)

	cases := map[string]struct {
		der  []byte
		want string
	}{
		"secret key only":                 {mustMarshal(t, testPKCS8{Algorithm: alg, PrivateKey: mustMarshal(t, secret)}), "Unsupported PKCS#8 layout"},
		"version 0 with publicKey":        {mustMarshal(t, testPKCS8{Algorithm: alg, PrivateKey: mustMarshal(t, both), PublicKey: pubField}), "Unsupported PKCS#8 layout"},
		"version 1 without publicKey":     {mustMarshal(t, testPKCS8{Version: 1, Algorithm: alg, PrivateKey: mustMarshal(t, both)}), "Unsupported PKCS#8 layout"},
		"version 1 with both keys inside": {mustMarshal(t, testPKCS8{Version: 1, Algorithm: alg, PrivateKey: mustMarshal(t, both), PublicKey: pubField}), "Unsupported PKCS#8 layout"},
		"version 2":                       {mustMarshal(t, testPKCS8{Version: 2, Algorithm: alg, PrivateKey: mustMarshal(t, secret), PublicKey: pubField}), "Unsupported PKCS#8 layout"},
		"no inner OCTET STRING":           {mustMarshal(t, testPKCS8{Algorithm: alg, PrivateKey: both}), "Failed to decode"},
		"trailing data in privateKey":     {mustMarshal(t, testPKCS8{Algorithm: alg, PrivateKey: append(mustMarshal(t, both), 0)}), "Trailing data"},
		"trailing data after the key":     {append(append([]byte{}, good...), 0), "Trailing data"},
		"parameters present": {mustMarshal(t, testPKCS8{Algorithm: pkix.AlgorithmIdentifier{Algorithm: ps.OID, Parameters: asn1.NullRawValue},
			PrivateKey: mustMarshal(t, both)}), "must not carry parameters"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := falcon.ParsePKCS8PrivateKey(c.der)
			require.ErrorContains(t, err, c.want)
		})
	}

	foreign := testPKCS8{Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 101, 112}}, PrivateKey: mustMarshal(t, both)}
	_, err = falcon.ParsePKCS8PrivateKey(mustMarshal(t, foreign))
	require.ErrorIs(t, err, falcon.ErrNotFalcon)
}
