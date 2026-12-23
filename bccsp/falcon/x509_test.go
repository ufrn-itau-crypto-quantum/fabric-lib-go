/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package falcon_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hyperledger/fabric-lib-go/bccsp/composite"
	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
	"github.com/hyperledger/fabric-lib-go/bccsp/pkixext"
	"github.com/hyperledger/fabric-lib-go/bccsp/pkixext/pkixexttest"
	"github.com/hyperledger/fabric-lib-go/bccsp/slhdsa"
	"github.com/stretchr/testify/require"
)

// The chain and CRL made by OpenSSL with oqs-provider; the origin is in testdata/oqs-provider/SOURCE.
const oqsProviderChain = "testdata/oqs-provider"

type certificateOuter struct {
	TBS                asn1.RawValue
	SignatureAlgorithm asn1.RawValue
	Signature          asn1.BitString
}

var serial atomic.Int64

func falconKey(t *testing.T, ps falcon.ParameterSet) *falcon.PrivateKey {
	t.Helper()
	sk, err := falcon.GenerateKey(ps)
	require.NoError(t, err)
	return sk
}

func ecdsaKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func caTemplate(name string) *x509.Certificate {
	return &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true, MaxPathLen: -1,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte(name),
	}
}

func leafTemplate(name string) *x509.Certificate {
	return &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, KeyUsage: x509.KeyUsageDigitalSignature, DNSNames: []string{name},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, SubjectKeyId: []byte(name),
	}
}

// issue issues tpl for pub, signed by priv on behalf of parent (nil to self-sign). It sets the
// serial number, and a validity of one hour around now when tpl has none.
func issue(t *testing.T, tpl, parent *x509.Certificate, pub crypto.PublicKey, priv crypto.Signer) *x509.Certificate {
	t.Helper()
	tpl.SerialNumber = big.NewInt(serial.Add(1))
	if tpl.NotAfter.IsZero() {
		tpl.NotBefore = time.Now().Add(-time.Hour)
		tpl.NotAfter = time.Now().Add(time.Hour)
	}
	cert, err := pkixexttest.CreateCertificate(tpl, parent, pub, priv)
	require.NoError(t, err)
	return cert
}

// rewriteFields replaces the elements of a DER SEQUENCE given by index.
func rewriteFields(t *testing.T, seqDER []byte, replace map[int][]byte) []byte {
	t.Helper()
	var seq asn1.RawValue
	_, err := asn1.Unmarshal(seqDER, &seq)
	require.NoError(t, err)
	var content []byte
	for i, rest := 0, seq.Bytes; len(rest) > 0; i++ {
		var field asn1.RawValue
		rest, err = asn1.Unmarshal(rest, &field)
		require.NoError(t, err)
		if r, ok := replace[i]; ok {
			content = append(content, r...)
		} else {
			content = append(content, field.FullBytes...)
		}
	}
	out, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: content})
	require.NoError(t, err)
	return out
}

// resign puts algID in both signature algorithm fields of cert and signs the result with signer.
func resign(t *testing.T, cert *x509.Certificate, algID []byte, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	var outer certificateOuter
	_, err := asn1.Unmarshal(cert.Raw, &outer)
	require.NoError(t, err)
	tbs := rewriteFields(t, outer.TBS.FullBytes, map[int][]byte{2: algID})
	sig, err := signer.Sign(rand.Reader, tbs, nil)
	require.NoError(t, err)
	der, err := asn1.Marshal(certificateOuter{
		TBS:                asn1.RawValue{FullBytes: tbs},
		SignatureAlgorithm: asn1.RawValue{FullBytes: algID},
		Signature:          asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)},
	})
	require.NoError(t, err)
	out, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return out
}

// issueCRL has crypto/x509 build a CRL with a throwaway key, then replaces the algorithm and the
// signature with those of signer.
func issueCRL(t *testing.T, issuer *x509.Certificate, signer crypto.Signer, revoked ...*big.Int) *pkix.CertificateList {
	t.Helper()
	var list []pkix.RevokedCertificate
	for _, sn := range revoked {
		list = append(list, pkix.RevokedCertificate{SerialNumber: sn, RevocationTime: time.Now()})
	}
	//nolint:staticcheck
	der, err := issuer.CreateCRL(rand.Reader, ecdsaKey(t), list, time.Now(), time.Now().Add(time.Hour))
	require.NoError(t, err)
	var outer certificateOuter
	_, err = asn1.Unmarshal(der, &outer)
	require.NoError(t, err)
	algID, err := pkixext.AlgorithmIdentifier(signer.Public())
	require.NoError(t, err)
	tbs := rewriteFields(t, outer.TBS.FullBytes, map[int][]byte{1: algID})
	sig, err := signer.Sign(rand.Reader, tbs, nil)
	require.NoError(t, err)
	der, err = asn1.Marshal(certificateOuter{
		TBS:                asn1.RawValue{FullBytes: tbs},
		SignatureAlgorithm: asn1.RawValue{FullBytes: algID},
		Signature:          asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)},
	})
	require.NoError(t, err)
	//nolint:staticcheck
	crl, err := x509.ParseCRL(der)
	require.NoError(t, err)
	return crl
}

func verifyOpts(roots []*x509.Certificate, intermediates ...*x509.Certificate) pkixext.VerifyOptions {
	return pkixext.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
}

func readPEMFile(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(oqsProviderChain, name))
	require.NoError(t, err)
	return raw
}

func readCertificate(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	certs, err := pkixext.ParseCertificatesPEM(readPEMFile(t, name))
	require.NoError(t, err)
	require.Len(t, certs, 1)
	return certs[0]
}

func TestFalconPKIXRegistry(t *testing.T) {
	for _, ps := range falcon.ParameterSets() {
		s, ok := pkixext.SchemeByOID(ps.OID)
		require.True(t, ok, ps.Name)
		require.Equal(t, "Falcon", s.Name())

		sk := falconKey(t, ps)
		spki, err := falcon.MarshalPKIXPublicKey(sk.PublicKey())
		require.NoError(t, err)
		require.True(t, falcon.IsPKIXPublicKey(spki))
		require.True(t, pkixext.IsExternalPublicKey(spki))
		pub, err := pkixext.ParsePKIXPublicKey(spki)
		require.NoError(t, err)
		require.True(t, sk.PublicKey().Equal(pub))

		pkcs8, err := falcon.MarshalPKCS8PrivateKey(sk)
		require.NoError(t, err)
		signer, err := pkixext.ParsePKCS8PrivateKey(pkcs8)
		require.NoError(t, err)
		require.IsType(t, &falcon.PrivateKey{}, signer)

		skid, err := pkixext.SubjectKeyID(sk.PublicKey())
		require.NoError(t, err)
		require.Equal(t, falcon.SubjectKeyID(sk.PublicKey()), skid)
	}

	ecSPKI, err := x509.MarshalPKIXPublicKey(&ecdsaKey(t).PublicKey)
	require.NoError(t, err)
	require.False(t, falcon.IsPKIXPublicKey(ecSPKI))
	require.False(t, falcon.IsPKIXPublicKey([]byte{0x30}))
}

func TestFalconCertificateChain(t *testing.T) {
	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			rootKey, interKey, leafKey := falconKey(t, ps), falconKey(t, ps), falconKey(t, ps)
			root := issue(t, caTemplate("root"), nil, rootKey.PublicKey(), rootKey)
			inter := issue(t, caTemplate("inter"), root, interKey.PublicKey(), rootKey)
			leaf := issue(t, leafTemplate("leaf"), inter, leafKey.PublicKey(), interKey)

			require.True(t, pkixext.IsSignedWithExternal(leaf))
			require.Nil(t, leaf.PublicKey)
			require.NoError(t, pkixext.CheckCertificateSignature(root, rootKey.PublicKey()))
			require.NoError(t, pkixext.CheckCertificateSignature(leaf, interKey.PublicKey()))
			require.Error(t, pkixext.CheckCertificateSignature(leaf, rootKey.PublicKey()))

			chains, err := pkixext.VerifyChain(leaf, verifyOpts([]*x509.Certificate{root}, inter))
			require.NoError(t, err)
			require.Len(t, chains, 1)
			require.Equal(t, []*x509.Certificate{leaf, inter, root}, chains[0])

			_, err = pkixext.VerifyChain(leaf, verifyOpts([]*x509.Certificate{root}))
			require.ErrorContains(t, err, "unknown authority")
		})
	}
}

func TestFalconMixedChains(t *testing.T) {
	t.Run("Falcon root, ECDSA leaf", func(t *testing.T) {
		rootKey := falconKey(t, falcon.Falcon1024)
		root := issue(t, caTemplate("root"), nil, rootKey.PublicKey(), rootKey)
		leaf := issue(t, leafTemplate("leaf"), root, ecdsaKey(t).Public(), rootKey)
		_, err := pkixext.VerifyChain(leaf, verifyOpts([]*x509.Certificate{root}))
		require.NoError(t, err)
	})

	t.Run("ECDSA root, Falcon intermediate and leaf", func(t *testing.T) {
		rootKey := ecdsaKey(t)
		root := issue(t, caTemplate("root"), nil, rootKey.Public(), rootKey)
		interKey := falconKey(t, falcon.FalconPadded512)
		inter := issue(t, caTemplate("inter"), root, interKey.PublicKey(), rootKey)
		leaf := issue(t, leafTemplate("leaf"), inter, falconKey(t, falcon.Falcon512).PublicKey(), interKey)
		_, err := pkixext.VerifyChain(leaf, verifyOpts([]*x509.Certificate{root}, inter))
		require.NoError(t, err)
	})

	t.Run("SLH-DSA root, Falcon intermediate", func(t *testing.T) {
		rootKey, err := slhdsa.GenerateKey(slhdsa.SHA2_128f)
		require.NoError(t, err)
		root := issue(t, caTemplate("root"), nil, rootKey.PublicKey(), rootKey)
		interKey := falconKey(t, falcon.Falcon1024)
		inter := issue(t, caTemplate("inter"), root, interKey.PublicKey(), rootKey)
		leaf := issue(t, leafTemplate("leaf"), inter, ecdsaKey(t).Public(), interKey)
		_, err = pkixext.VerifyChain(leaf, verifyOpts([]*x509.Certificate{root}, inter))
		require.NoError(t, err)
	})

	t.Run("Falcon root, composite intermediate", func(t *testing.T) {
		rootKey := falconKey(t, falcon.FalconPadded1024)
		root := issue(t, caTemplate("root"), nil, rootKey.PublicKey(), rootKey)
		alg, err := composite.AlgorithmForLevel(65)
		require.NoError(t, err)
		interKey, err := composite.GenerateKey(alg)
		require.NoError(t, err)
		inter := issue(t, caTemplate("inter"), root, interKey.PublicKey(), rootKey)
		leaf := issue(t, leafTemplate("leaf"), inter, falconKey(t, falcon.Falcon512).PublicKey(), interKey)
		_, err = pkixext.VerifyChain(leaf, verifyOpts([]*x509.Certificate{root}, inter))
		require.NoError(t, err)
	})
}

func TestFalconCertificateRejectsTampering(t *testing.T) {
	rootKey, interKey := falconKey(t, falcon.Falcon512), falconKey(t, falcon.Falcon512)
	root := issue(t, caTemplate("root"), nil, rootKey.PublicKey(), rootKey)
	inter := issue(t, caTemplate("inter"), root, interKey.PublicKey(), rootKey)
	leaf := issue(t, leafTemplate("leaf"), inter, falconKey(t, falcon.Falcon512).PublicKey(), interKey)
	roots := []*x509.Certificate{root}

	t.Run("signature", func(t *testing.T) {
		var outer certificateOuter
		_, err := asn1.Unmarshal(leaf.Raw, &outer)
		require.NoError(t, err)
		outer.Signature.Bytes = append([]byte(nil), outer.Signature.Bytes...)
		outer.Signature.Bytes[len(outer.Signature.Bytes)/2] ^= 0x01
		der, err := asn1.Marshal(outer)
		require.NoError(t, err)
		tampered, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		require.Error(t, pkixext.CheckCertificateSignature(tampered, interKey.PublicKey()))
		_, err = pkixext.VerifyChain(tampered, verifyOpts(roots, inter))
		require.Error(t, err)
	})

	t.Run("tbsCertificate", func(t *testing.T) {
		var outer certificateOuter
		_, err := asn1.Unmarshal(leaf.Raw, &outer)
		require.NoError(t, err)
		tbs := append([]byte(nil), outer.TBS.FullBytes...)
		i := bytes.Index(tbs, []byte("leaf"))
		require.GreaterOrEqual(t, i, 0)
		tbs[i+3] = 'g'
		outer.TBS = asn1.RawValue{FullBytes: tbs}
		der, err := asn1.Marshal(outer)
		require.NoError(t, err)
		tampered, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		require.Error(t, pkixext.CheckCertificateSignature(tampered, interKey.PublicKey()))
		_, err = pkixext.VerifyChain(tampered, verifyOpts(roots, inter))
		require.Error(t, err)
	})

	t.Run("other issuer key", func(t *testing.T) {
		forged := issue(t, leafTemplate("leaf"), inter, falconKey(t, falcon.Falcon512).PublicKey(), falconKey(t, falcon.Falcon512))
		_, err := pkixext.VerifyChain(forged, verifyOpts(roots, inter))
		require.Error(t, err)
	})

	t.Run("expired", func(t *testing.T) {
		tpl := leafTemplate("leaf")
		tpl.NotBefore = time.Now().Add(-2 * time.Hour)
		tpl.NotAfter = time.Now().Add(-time.Hour)
		expired := issue(t, tpl, inter, falconKey(t, falcon.Falcon512).PublicKey(), interKey)
		_, err := pkixext.VerifyChain(expired, verifyOpts(roots, inter))
		require.Error(t, err)
	})
}

// A certificate is checked against the AlgorithmIdentifier of the issuer key, so a signature
// labelled with the OID of the other format fails with the real issuer key. With the same key
// bytes under the unpadded OID, a padded signature passes, as in TestFalconSignatureFormatsAcrossSets.
// Keeping one key under one OID is a policy matter of the CA.
func TestFalconCertificateFormatsAcrossSets(t *testing.T) {
	pairs := [][2]falcon.ParameterSet{
		{falcon.FalconPadded512, falcon.Falcon512},
		{falcon.Falcon512, falcon.FalconPadded512},
		{falcon.FalconPadded1024, falcon.Falcon1024},
		{falcon.Falcon1024, falcon.FalconPadded1024},
	}
	for _, pair := range pairs {
		signer, label := pair[0], pair[1]
		t.Run(signer.Name+" labelled "+label.Name, func(t *testing.T) {
			issuerKey := falconKey(t, signer)
			root := issue(t, caTemplate("root"), nil, issuerKey.PublicKey(), issuerKey)
			labelID, err := falcon.AlgorithmIdentifier(label)
			require.NoError(t, err)
			relabelled := resign(t, root, labelID, issuerKey)

			require.ErrorContains(t, pkixext.CheckCertificateSignature(relabelled, issuerKey.PublicKey()), "but the issuer key is")
			_, err = pkixext.VerifyChain(relabelled, verifyOpts([]*x509.Certificate{root}))
			require.Error(t, err)

			sameKeyOtherOID, err := falcon.ParsePublicKey(label, issuerKey.PublicKey().Bytes())
			require.NoError(t, err)
			err = pkixext.CheckCertificateSignature(relabelled, sameKeyOtherOID)
			if signer.Padded() {
				require.NoError(t, err)
			} else if len(relabelled.Signature) != label.SignatureSize() {
				require.Error(t, err)
			}
		})
	}
}

func TestFalconCRL(t *testing.T) {
	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			rootKey := falconKey(t, ps)
			root := issue(t, caTemplate("root"), nil, rootKey.PublicKey(), rootKey)
			crl := issueCRL(t, root, rootKey, big.NewInt(42))

			require.True(t, pkixext.IsCRLSignedWithExternal(crl))
			require.NoError(t, pkixext.CheckCRLSignature(crl, rootKey.PublicKey()))
			require.Error(t, root.CheckCRLSignature(crl))
			require.Equal(t, big.NewInt(42), crl.TBSCertList.RevokedCertificates[0].SerialNumber)

			require.Error(t, pkixext.CheckCRLSignature(crl, falconKey(t, ps).PublicKey()))
			tampered := *crl
			tampered.TBSCertList.Raw = append([]byte(nil), crl.TBSCertList.Raw...)
			tampered.TBSCertList.Raw[len(tampered.TBSCertList.Raw)-1] ^= 1
			require.Error(t, pkixext.CheckCRLSignature(&tampered, rootKey.PublicKey()))
		})
	}
}

func TestFalconTLSKeyPairAndPeer(t *testing.T) {
	rootKey, interKey, leafKey := falconKey(t, falcon.Falcon1024), falconKey(t, falcon.FalconPadded1024), falconKey(t, falcon.Falcon512)
	root := issue(t, caTemplate("root"), nil, rootKey.PublicKey(), rootKey)
	inter := issue(t, caTemplate("inter"), root, interKey.PublicKey(), rootKey)
	leaf := issue(t, leafTemplate("localhost"), inter, leafKey.PublicKey(), interKey)

	keyDER, err := falcon.MarshalPKCS8PrivateKey(leafKey)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPEM := append(pkixexttest.PEM(leaf), pkixexttest.PEM(inter)...)

	pair, err := pkixext.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	require.Equal(t, leaf.Raw, pair.Leaf.Raw)
	require.Len(t, pair.Certificate, 2)
	require.IsType(t, &falcon.PrivateKey{}, pair.PrivateKey)

	otherDER, err := falcon.MarshalPKCS8PrivateKey(falconKey(t, falcon.Falcon512))
	require.NoError(t, err)
	_, err = pkixext.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: otherDER}))
	require.ErrorContains(t, err, "does not match")

	chains, err := pkixext.VerifyTLSPeer(pair.Certificate, pkixext.TLSVerifyOptions{
		Roots: []*x509.Certificate{root}, DNSName: "localhost", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	require.NoError(t, err)
	require.Equal(t, []*x509.Certificate{leaf, inter, root}, chains[0])
	_, err = pkixext.VerifyTLSPeer(pair.Certificate, pkixext.TLSVerifyOptions{
		Roots: []*x509.Certificate{root}, DNSName: "other.host", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	require.Error(t, err)
}

func TestFalconOQSProviderChainFixture(t *testing.T) {
	root := readCertificate(t, "root.pem")
	inter := readCertificate(t, "inter.pem")
	roots := []*x509.Certificate{root}

	for _, name := range []string{"falcon512", "falconpadded512"} {
		t.Run(name, func(t *testing.T) {
			leaf := readCertificate(t, "leaf-"+name+".pem")
			chains, err := pkixext.VerifyChain(leaf, pkixext.VerifyOptions{
				Roots: roots, Intermediates: []*x509.Certificate{inter}, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			require.NoError(t, err)
			require.Equal(t, []*x509.Certificate{leaf, inter, root}, chains[0])

			pair, err := pkixext.X509KeyPair(readPEMFile(t, "leaf-"+name+".pem"), readPEMFile(t, "leaf-"+name+".key"))
			require.NoError(t, err)
			require.IsType(t, &falcon.PrivateKey{}, pair.PrivateKey)
		})
	}

	interPub, err := pkixext.ParsePKIXPublicKey(inter.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	require.Equal(t, falcon.FalconPadded1024.Name, interPub.(*falcon.PublicKey).ParameterSet.Name)

	block, _ := pem.Decode(readPEMFile(t, "crl.pem"))
	require.NotNil(t, block)
	//nolint:staticcheck
	crl, err := x509.ParseCRL(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, pkixext.CheckCRLSignature(crl, interPub))
	require.Len(t, crl.TBSCertList.RevokedCertificates, 1)
	require.Equal(t, big.NewInt(4), crl.TBSCertList.RevokedCertificates[0].SerialNumber)
	rootPub, err := pkixext.ParsePKIXPublicKey(root.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	require.Error(t, pkixext.CheckCRLSignature(crl, rootPub))
}
