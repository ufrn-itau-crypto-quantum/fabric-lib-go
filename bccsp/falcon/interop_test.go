/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package falcon_test

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
	"github.com/hyperledger/fabric-lib-go/bccsp/pkixext/pkixexttest"
	"github.com/stretchr/testify/require"
)

var opensslNames = map[string]string{
	"Falcon-512":         "falcon512",
	"Falcon-1024":        "falcon1024",
	"Falcon-padded-512":  "falconpadded512",
	"Falcon-padded-1024": "falconpadded1024",
}

// openssl runs the OpenSSL CLI with oqs-provider loaded from FALCON_OQSPROVIDER_DIR.
func openssl(t *testing.T, args ...string) []byte {
	t.Helper()
	cmd := args[0]
	full := append([]string{cmd, "-provider-path", os.Getenv("FALCON_OQSPROVIDER_DIR"),
		"-provider", "default", "-provider", "oqsprovider"}, args[1:]...)
	out, err := exec.Command("openssl", full...).CombinedOutput()
	require.NoError(t, err, "openssl %v: %s", full, out)
	return out
}

func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600))
}

func readDER(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	return raw
}

// TestFalconOQSProviderCertificateInterop has the OpenSSL CLI verify a certificate chain and a
// CRL issued in Go. It runs only when FALCON_OQSPROVIDER_DIR is set.
func TestFalconOQSProviderCertificateInterop(t *testing.T) {
	dir := os.Getenv("FALCON_OQSPROVIDER_DIR")
	if dir == "" {
		t.Skip("FALCON_OQSPROVIDER_DIR is not set")
	}
	if _, err := os.Stat(filepath.Join(dir, "oqsprovider.so")); err != nil {
		t.Skipf("no oqsprovider.so in %s", dir)
	}
	tmp := t.TempDir()
	rootKey, interKey := falconKey(t, falcon.Falcon1024), falconKey(t, falcon.FalconPadded1024)
	root := issue(t, caTemplate("root"), nil, rootKey.PublicKey(), rootKey)
	inter := issue(t, caTemplate("inter"), root, interKey.PublicKey(), rootKey)
	leaves := []*x509.Certificate{
		issue(t, leafTemplate("localhost"), inter, falconKey(t, falcon.Falcon512).PublicKey(), interKey),
		issue(t, leafTemplate("localhost"), inter, falconKey(t, falcon.FalconPadded512).PublicKey(), interKey),
	}
	crl := issueCRL(t, inter, interKey, leaves[1].SerialNumber)

	write := func(name string, data []byte) string {
		path := filepath.Join(tmp, name)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}
	rootFile := write("root.pem", pkixexttest.PEM(root))
	interFile := write("inter.pem", pkixexttest.PEM(inter))
	for i, leaf := range leaves {
		leafFile := write(fmt.Sprintf("leaf%d.pem", i), pkixexttest.PEM(leaf))
		out := openssl(t, "verify", "-CAfile", rootFile, "-untrusted", interFile, leafFile)
		require.Contains(t, string(out), ": OK")
	}
	crlDER, err := asn1.Marshal(*crl)
	require.NoError(t, err)
	crlFile := write("crl.pem", pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER}))
	out := openssl(t, "crl", "-in", crlFile, "-CAfile", interFile, "-noout")
	require.Contains(t, string(out), "verify OK")
}

// TestFalconOQSProviderInterop checks keys and signatures in both directions against the OpenSSL
// CLI with oqs-provider. It runs only when FALCON_OQSPROVIDER_DIR names the directory that holds
// oqsprovider.so.
func TestFalconOQSProviderInterop(t *testing.T) {
	dir := os.Getenv("FALCON_OQSPROVIDER_DIR")
	if dir == "" {
		t.Skip("FALCON_OQSPROVIDER_DIR is not set")
	}
	if _, err := os.Stat(filepath.Join(dir, "oqsprovider.so")); err != nil {
		t.Skipf("no oqsprovider.so in %s", dir)
	}
	msg := []byte("falcon interoperability with oqs-provider")

	for _, ps := range falcon.ParameterSets() {
		name := opensslNames[ps.Name]
		t.Run(ps.Name, func(t *testing.T) {
			tmp := t.TempDir()
			msgFile := filepath.Join(tmp, "msg.bin")
			require.NoError(t, os.WriteFile(msgFile, msg, 0o600))

			goKey, err := falcon.GenerateKey(ps)
			require.NoError(t, err)
			goKeyDER, err := falcon.MarshalPKCS8PrivateKey(goKey)
			require.NoError(t, err)
			goPubDER, err := falcon.MarshalPKIXPublicKey(goKey.PublicKey())
			require.NoError(t, err)
			goKeyFile := filepath.Join(tmp, "go-key.pem")
			goPubFile := filepath.Join(tmp, "go-pub.pem")
			writePEM(t, goKeyFile, "PRIVATE KEY", goKeyDER)
			writePEM(t, goPubFile, "PUBLIC KEY", goPubDER)

			reencoded := filepath.Join(tmp, "go-key-openssl.der")
			openssl(t, "pkey", "-in", goKeyFile, "-outform", "DER", "-out", reencoded)
			require.Equal(t, goKeyDER, readDER(t, reencoded), "OpenSSL rewrites the Go PKCS#8 unchanged")
			derivedPub := filepath.Join(tmp, "go-pub-openssl.der")
			openssl(t, "pkey", "-in", goKeyFile, "-pubout", "-outform", "DER", "-out", derivedPub)
			require.Equal(t, goPubDER, readDER(t, derivedPub), "OpenSSL derives the Go SPKI")

			sslSig := filepath.Join(tmp, "openssl.sig")
			openssl(t, "pkeyutl", "-sign", "-rawin", "-inkey", goKeyFile, "-in", msgFile, "-out", sslSig)
			require.NoError(t, falcon.Verify(goKey.PublicKey(), msg, readDER(t, sslSig)))

			goSig, err := goKey.Sign(nil, msg, nil)
			require.NoError(t, err)
			goSigFile := filepath.Join(tmp, "go.sig")
			require.NoError(t, os.WriteFile(goSigFile, goSig, 0o600))
			openssl(t, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", goPubFile, "-in", msgFile, "-sigfile", goSigFile)

			sslKeyFile := filepath.Join(tmp, "openssl-key.der")
			sslPubFile := filepath.Join(tmp, "openssl-pub.der")
			openssl(t, "genpkey", "-algorithm", name, "-outform", "DER", "-out", sslKeyFile)
			openssl(t, "pkey", "-in", sslKeyFile, "-inform", "DER", "-pubout", "-outform", "DER", "-out", sslPubFile)
			sslKey, err := falcon.ParsePKCS8PrivateKey(readDER(t, sslKeyFile))
			require.NoError(t, err)
			remarshalled, err := falcon.MarshalPKCS8PrivateKey(sslKey)
			require.NoError(t, err)
			require.Equal(t, readDER(t, sslKeyFile), remarshalled, "Go rewrites the OpenSSL PKCS#8 unchanged")
			sslPub, err := falcon.ParsePKIXPublicKey(readDER(t, sslPubFile))
			require.NoError(t, err)
			require.True(t, sslPub.Equal(sslKey.PublicKey()))
		})
	}
}
