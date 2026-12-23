/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package sw

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
	bccspsigner "github.com/hyperledger/fabric-lib-go/bccsp/signer"
	"github.com/stretchr/testify/require"
)

// oqs-provider keys and signatures; the origin is in testdata/falcon/SOURCE.
const falconFixtures = "testdata/falcon"

var falconFixtureNames = map[string]string{
	"Falcon-512":         "falcon512",
	"Falcon-1024":        "falcon1024",
	"Falcon-padded-512":  "falconpadded512",
	"Falcon-padded-1024": "falconpadded1024",
}

type falconFixture struct {
	pkcs8, spki, msg, sig []byte
}

func readFalconPEM(t *testing.T, path, blockType string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	block, rest := pem.Decode(raw)
	require.NotNil(t, block)
	require.Empty(t, rest)
	require.Equal(t, blockType, block.Type)
	return block.Bytes
}

func loadFalconFixture(t *testing.T, ps falcon.ParameterSet) falconFixture {
	t.Helper()
	dir := filepath.Join(falconFixtures, falconFixtureNames[ps.Name])
	msg, err := os.ReadFile(filepath.Join(falconFixtures, "msg.bin"))
	require.NoError(t, err)
	sig, err := os.ReadFile(filepath.Join(dir, "sig.bin"))
	require.NoError(t, err)
	return falconFixture{
		pkcs8: readFalconPEM(t, filepath.Join(dir, "key.pem"), "PRIVATE KEY"),
		spki:  readFalconPEM(t, filepath.Join(dir, "pub.pem"), "PUBLIC KEY"),
		msg:   msg,
		sig:   sig,
	}
}

func TestFalconBCCSPKeyGen(t *testing.T) {
	msg := []byte("message")
	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			dir := t.TempDir()
			csp := newCompositeTestCSP(t, dir)

			k, err := csp.KeyGen(&bccsp.FalconKeyGenOpts{OID: ps.OID})
			require.NoError(t, err)
			require.IsType(t, &falconPrivateKey{}, k)
			require.True(t, k.Private())
			require.False(t, k.Symmetric())
			_, err = k.Bytes()
			require.Error(t, err)

			pub, err := k.PublicKey()
			require.NoError(t, err)
			require.False(t, pub.Private())
			require.Equal(t, k.SKI(), pub.SKI())
			raw := k.(*falconPrivateKey).privKey.PublicKey().Bytes()
			sum := sha256.Sum256(raw)
			require.Equal(t, sum[:], k.SKI())

			spki, err := pub.Bytes()
			require.NoError(t, err)
			parsed, err := falcon.ParsePKIXPublicKey(spki)
			require.NoError(t, err)
			require.Equal(t, ps.Name, parsed.ParameterSet.Name)

			sig, err := csp.Sign(k, msg, nil)
			require.NoError(t, err)
			valid, err := csp.Verify(pub, sig, msg, nil)
			require.NoError(t, err)
			require.True(t, valid)
			valid, err = csp.Verify(k, sig, msg, nil)
			require.NoError(t, err)
			require.True(t, valid)
			valid, err = csp.Verify(pub, sig, []byte("other"), nil)
			require.NoError(t, err)
			require.False(t, valid)
			tampered := append([]byte{}, sig...)
			tampered[len(tampered)/2] ^= 0x01
			valid, err = csp.Verify(pub, tampered, msg, nil)
			require.NoError(t, err)
			require.False(t, valid)
		})
	}
}

func TestFalconBCCSPKeyGenRejectsOtherOIDs(t *testing.T) {
	csp := newCompositeTestCSP(t, t.TempDir())
	_, err := csp.KeyGen(&bccsp.FalconKeyGenOpts{OID: asn1.ObjectIdentifier{1, 3, 9999, 3, 12}, Temporary: true})
	require.Error(t, err)
	_, err = csp.KeyGen(&bccsp.FalconKeyGenOpts{Temporary: true})
	require.Error(t, err)
}

func TestFalconBCCSPEphemeralKeyIsNotStored(t *testing.T) {
	dir := t.TempDir()
	csp := newCompositeTestCSP(t, dir)
	_, err := csp.KeyGen(&bccsp.FalconKeyGenOpts{OID: falcon.Falcon512.OID, Temporary: true})
	require.NoError(t, err)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestFalconBCCSPRejectsHashOpts(t *testing.T) {
	csp := newCompositeTestCSP(t, t.TempDir())
	k, err := csp.KeyGen(&bccsp.FalconKeyGenOpts{OID: falcon.Falcon512.OID, Temporary: true})
	require.NoError(t, err)
	for _, opts := range []bccsp.SignerOpts{crypto.SHA256, crypto.SHA384} {
		_, err := csp.Sign(k, []byte("message"), opts)
		require.ErrorContains(t, err, "not a")
	}
	_, err = csp.Sign(k, []byte("message"), crypto.Hash(0))
	require.NoError(t, err)
}

func TestFalconBCCSPImportOQSProviderFixtures(t *testing.T) {
	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			fx := loadFalconFixture(t, ps)
			csp := newCompositeTestCSP(t, t.TempDir())

			priv, err := csp.KeyImport(fx.pkcs8, &bccsp.FalconPrivateKeyImportOpts{Temporary: true})
			require.NoError(t, err)
			pub, err := priv.PublicKey()
			require.NoError(t, err)
			spki, err := pub.Bytes()
			require.NoError(t, err)
			require.Equal(t, fx.spki, spki)

			fromPKIX, err := csp.KeyImport(fx.spki, &bccsp.FalconPKIXPublicKeyImportOpts{Temporary: true})
			require.NoError(t, err)
			require.Equal(t, priv.SKI(), fromPKIX.SKI())

			goPub, err := falcon.ParsePKIXPublicKey(fx.spki)
			require.NoError(t, err)
			fromGo, err := csp.KeyImport(goPub, &bccsp.FalconGoPublicKeyImportOpts{Temporary: true})
			require.NoError(t, err)
			require.Equal(t, priv.SKI(), fromGo.SKI())

			valid, err := csp.Verify(fromPKIX, fx.sig, fx.msg, nil)
			require.NoError(t, err)
			require.True(t, valid)

			sig, err := csp.Sign(priv, fx.msg, nil)
			require.NoError(t, err)
			valid, err = csp.Verify(fromPKIX, sig, fx.msg, nil)
			require.NoError(t, err)
			require.True(t, valid)

			remarshalled, err := falcon.MarshalPKCS8PrivateKey(priv.(*falconPrivateKey).privKey)
			require.NoError(t, err)
			require.Equal(t, fx.pkcs8, remarshalled)
		})
	}
}

func TestFalconBCCSPKeystore(t *testing.T) {
	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			fx := loadFalconFixture(t, ps)
			msg := []byte("message")
			dir := t.TempDir()
			csp := newCompositeTestCSP(t, dir)

			priv, err := csp.KeyImport(fx.pkcs8, &bccsp.FalconPrivateKeyImportOpts{Temporary: false})
			require.NoError(t, err)
			ski := hex.EncodeToString(priv.SKI())
			require.Equal(t, fx.pkcs8, readFalconPEM(t, filepath.Join(dir, ski+"_sk"), "PRIVATE KEY"))

			other := newCompositeTestCSP(t, dir)
			fromPKIX, err := other.KeyImport(fx.spki, &bccsp.FalconPKIXPublicKeyImportOpts{Temporary: true})
			require.NoError(t, err)
			loaded, err := other.GetKey(fromPKIX.SKI())
			require.NoError(t, err)
			require.True(t, loaded.Private())
			sig, err := other.Sign(loaded, msg, nil)
			require.NoError(t, err)
			valid, err := other.Verify(fromPKIX, sig, msg, nil)
			require.NoError(t, err)
			require.True(t, valid)

			require.NoError(t, os.Rename(filepath.Join(dir, ski+"_sk"), filepath.Join(dir, "renamed")))
			searched, err := newCompositeTestCSP(t, dir).GetKey(priv.SKI())
			require.NoError(t, err)
			require.IsType(t, &falconPrivateKey{}, searched)
			require.Equal(t, priv.SKI(), searched.SKI())

			_, err = csp.KeyImport(fx.spki, &bccsp.FalconPKIXPublicKeyImportOpts{Temporary: false})
			require.NoError(t, err)
			require.Equal(t, fx.spki, readFalconPEM(t, filepath.Join(dir, ski+"_pk"), "PUBLIC KEY"))
			loadedPub, err := newCompositeTestCSP(t, dir).GetKey(priv.SKI())
			require.NoError(t, err)
			require.IsType(t, &falconPublicKey{}, loadedPub)
		})
	}
}

func TestFalconBCCSPEncryptedPEM(t *testing.T) {
	pwd := []byte("password")
	sk, err := falcon.GenerateKey(falcon.Falcon1024)
	require.NoError(t, err)

	privPEM, err := privateKeyToPEM(sk, pwd)
	require.NoError(t, err)
	block, _ := pem.Decode(privPEM)
	require.NotNil(t, block)
	require.True(t, x509.IsEncryptedPEMBlock(block))
	loaded, err := pemToPrivateKey(privPEM, pwd)
	require.NoError(t, err)
	require.True(t, sk.Equal(loaded.(*falcon.PrivateKey)))
	_, err = pemToPrivateKey(privPEM, []byte("wrong"))
	require.Error(t, err)

	pubPEM, err := publicKeyToPEM(sk.PublicKey(), pwd)
	require.NoError(t, err)
	loadedPub, err := pemToPublicKey(pubPEM, pwd)
	require.NoError(t, err)
	require.True(t, sk.PublicKey().Equal(loadedPub.(*falcon.PublicKey)))

	der, err := privateKeyToDER(sk)
	require.NoError(t, err)
	fromDER, err := derToPrivateKey(der)
	require.NoError(t, err)
	require.True(t, sk.Equal(fromDER.(*falcon.PrivateKey)))
}

func TestFalconBCCSPSigner(t *testing.T) {
	fx := loadFalconFixture(t, falcon.FalconPadded512)
	csp := newCompositeTestCSP(t, t.TempDir())
	priv, err := csp.KeyImport(fx.pkcs8, &bccsp.FalconPrivateKeyImportOpts{Temporary: true})
	require.NoError(t, err)
	msg := []byte("message")

	signer, err := bccspsigner.New(csp, priv)
	require.NoError(t, err)
	pub, ok := signer.Public().(*falcon.PublicKey)
	require.True(t, ok)
	spki, err := falcon.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	require.Equal(t, fx.spki, spki)

	sig, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
	require.NoError(t, err)
	require.NoError(t, falcon.Verify(pub, msg, sig))

	_, err = signer.Sign(rand.Reader, msg, crypto.SHA256)
	require.Error(t, err)
}

// The chain made by OpenSSL with oqs-provider; the origin is in ../falcon/testdata/oqs-provider/SOURCE.
func TestFalconBCCSPImportFromCertificate(t *testing.T) {
	const chain = "../falcon/testdata/oqs-provider"
	csp := newCompositeTestCSP(t, t.TempDir())
	parse := func(name string) *x509.Certificate {
		cert, err := x509.ParseCertificate(readFalconPEM(t, filepath.Join(chain, name), "CERTIFICATE"))
		require.NoError(t, err)
		return cert
	}
	inter := parse("inter.pem")
	interPub, err := csp.KeyImport(inter, &bccsp.X509PublicKeyImportOpts{Temporary: true})
	require.NoError(t, err)

	for _, name := range []string{"falcon512", "falconpadded512"} {
		t.Run(name, func(t *testing.T) {
			leaf := parse("leaf-" + name + ".pem")
			fromCert, err := csp.KeyImport(leaf, &bccsp.X509PublicKeyImportOpts{Temporary: true})
			require.NoError(t, err)
			require.IsType(t, &falconPublicKey{}, fromCert)
			spki, err := fromCert.Bytes()
			require.NoError(t, err)
			require.Equal(t, leaf.RawSubjectPublicKeyInfo, spki)

			priv, err := csp.KeyImport(readFalconPEM(t, filepath.Join(chain, "leaf-"+name+".key"), "PRIVATE KEY"),
				&bccsp.FalconPrivateKeyImportOpts{Temporary: true})
			require.NoError(t, err)
			require.Equal(t, priv.SKI(), fromCert.SKI())

			valid, err := csp.Verify(interPub, leaf.Signature, leaf.RawTBSCertificate, nil)
			require.NoError(t, err)
			require.True(t, valid)
		})
	}

	truncated, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: falcon.Falcon512.OID},
		PublicKey: asn1.BitString{Bytes: make([]byte, 10), BitLength: 80},
	})
	require.NoError(t, err)
	_, err = csp.KeyImport(&x509.Certificate{RawSubjectPublicKeyInfo: truncated}, &bccsp.X509PublicKeyImportOpts{Temporary: true})
	require.ErrorContains(t, err, "Invalid Falcon public key in certificate")
}

func TestFalconBCCSPRejectsOtherKeys(t *testing.T) {
	csp := newCompositeTestCSP(t, t.TempDir())
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	pkcs8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	require.NoError(t, err)
	_, err = csp.KeyImport(pkcs8, &bccsp.FalconPrivateKeyImportOpts{Temporary: true})
	require.Error(t, err)
	_, err = csp.KeyImport(nil, &bccsp.FalconPrivateKeyImportOpts{Temporary: true})
	require.Error(t, err)
	_, err = csp.KeyImport("not bytes", &bccsp.FalconPrivateKeyImportOpts{Temporary: true})
	require.Error(t, err)

	spki, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	require.NoError(t, err)
	_, err = csp.KeyImport(spki, &bccsp.FalconPKIXPublicKeyImportOpts{Temporary: true})
	require.Error(t, err)
	_, err = csp.KeyImport(&ecKey.PublicKey, &bccsp.FalconGoPublicKeyImportOpts{Temporary: true})
	require.Error(t, err)

	_, err = csp.KeyGen(&bccsp.SLHDSAKeyGenOpts{OID: falcon.Falcon512.OID, Temporary: true})
	require.Error(t, err)
}
