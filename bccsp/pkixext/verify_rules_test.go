/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pkixext_test

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
	"github.com/hyperledger/fabric-lib-go/bccsp/pkixext"
	"github.com/hyperledger/fabric-lib-go/bccsp/slhdsa"
	"github.com/stretchr/testify/require"
)

type keyKind struct {
	name     string
	external bool
	newKey   func(t *testing.T) crypto.Signer
}

var keyKinds = []keyKind{
	{name: "ECDSA", newKey: func(t *testing.T) crypto.Signer { return ecdsaKey(t) }},
	{name: "Composite-44", external: true, newKey: func(t *testing.T) crypto.Signer { return compositeKey(t, 44) }},
	{name: "SLH-DSA-SHA2-128f", external: true, newKey: func(t *testing.T) crypto.Signer { return slhdsaKey(t, slhdsa.SHA2_128f) }},
	{name: "Falcon-512", external: true, newKey: func(t *testing.T) crypto.Signer { return falconKey(t, falcon.Falcon512) }},
	{name: "Falcon-padded-1024", external: true, newKey: func(t *testing.T) crypto.Signer { return falconKey(t, falcon.FalconPadded1024) }},
}

func falconKey(t *testing.T, ps falcon.ParameterSet) *falcon.PrivateKey {
	t.Helper()
	key, err := falcon.GenerateKey(ps)
	require.NoError(t, err)
	return key
}

type chainUnderTest struct {
	leaf          *x509.Certificate
	roots         []*x509.Certificate
	intermediates []*x509.Certificate
	keyUsages     []x509.ExtKeyUsage
}

type ruleCase struct {
	name  string
	build func(t *testing.T, newKey func(*testing.T) crypto.Signer) chainUnderTest
	// want is the result of VerifyChain, goWant the result of x509.Certificate.Verify on the
	// classical chain. They differ only where VerifyChain rejects name constraints.
	want, goWant bool
	// errContains, when set, is a part of the error of VerifyChain.
	errContains string
}

func expired(tpl *x509.Certificate) *x509.Certificate {
	tpl.NotBefore = time.Now().Add(-2 * time.Hour)
	tpl.NotAfter = time.Now().Add(-time.Hour)
	return tpl
}

func notYetValid(tpl *x509.Certificate) *x509.Certificate {
	tpl.NotBefore = time.Now().Add(time.Hour)
	tpl.NotAfter = time.Now().Add(2 * time.Hour)
	return tpl
}

func pathLen(tpl *x509.Certificate, n int) *x509.Certificate {
	tpl.MaxPathLen = n
	tpl.MaxPathLenZero = n == 0
	return tpl
}

func criticalExtension(tpl *x509.Certificate) *x509.Certificate {
	tpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 9999, 99, 1}, Critical: true, Value: []byte{5, 0}}}
	return tpl
}

// directoryNameConstraints returns a non-critical NameConstraints extension that permits only a
// directoryName, a name type that crypto/x509 does not parse into the constraint fields.
func directoryNameConstraints(t *testing.T) pkix.Extension {
	t.Helper()
	name, err := asn1.Marshal(pkix.Name{CommonName: "allowed"}.ToRDNSequence())
	require.NoError(t, err)
	base, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: name})
	require.NoError(t, err)
	subtree, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: base})
	require.NoError(t, err)
	permitted, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: subtree})
	require.NoError(t, err)
	value, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: permitted})
	require.NoError(t, err)
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 30}, Value: value}
}

// threeLevels builds root, intermediate and leaf from the given templates.
func threeLevels(t *testing.T, newKey func(*testing.T) crypto.Signer, rootTpl, interTpl, leafTpl *x509.Certificate) chainUnderTest {
	rootKey, interKey := newKey(t), newKey(t)
	root := issueCert(t, rootTpl, nil, rootKey.Public(), rootKey)
	inter := issueCert(t, interTpl, root, interKey.Public(), rootKey)
	leaf := issueCert(t, leafTpl, inter, newKey(t).Public(), interKey)
	return chainUnderTest{leaf: leaf, roots: []*x509.Certificate{root}, intermediates: []*x509.Certificate{inter}}
}

var ruleCases = []ruleCase{
	{
		name: "valid chain", want: true, goWant: true,
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			return threeLevels(t, k, caTemplate("root"), caTemplate("inter"), leafTemplate("leaf"))
		},
	},
	{
		name: "expired leaf",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			return threeLevels(t, k, caTemplate("root"), caTemplate("inter"), expired(leafTemplate("leaf")))
		},
	},
	{
		name: "leaf not yet valid",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			return threeLevels(t, k, caTemplate("root"), caTemplate("inter"), notYetValid(leafTemplate("leaf")))
		},
	},
	{
		name: "expired intermediate",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			return threeLevels(t, k, caTemplate("root"), expired(caTemplate("inter")), leafTemplate("leaf"))
		},
	},
	{
		name: "expired root",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			return threeLevels(t, k, expired(caTemplate("root")), caTemplate("inter"), leafTemplate("leaf"))
		},
	},
	{
		name: "intermediate is not a CA",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			inter := caTemplate("inter")
			inter.IsCA = false
			return threeLevels(t, k, caTemplate("root"), inter, leafTemplate("leaf"))
		},
	},
	{
		name: "intermediate without basic constraints",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			inter := caTemplate("inter")
			inter.IsCA, inter.BasicConstraintsValid = false, false
			return threeLevels(t, k, caTemplate("root"), inter, leafTemplate("leaf"))
		},
	},
	{
		name: "root path length zero above an intermediate", errContains: "allows at most 0",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			return threeLevels(t, k, pathLen(caTemplate("root"), 0), caTemplate("inter"), leafTemplate("leaf"))
		},
	},
	{
		name: "root path length zero above the leaf", want: true, goWant: true,
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			rootKey := k(t)
			root := issueCert(t, pathLen(caTemplate("root"), 0), nil, rootKey.Public(), rootKey)
			leaf := issueCert(t, leafTemplate("leaf"), root, k(t).Public(), rootKey)
			return chainUnderTest{leaf: leaf, roots: []*x509.Certificate{root}}
		},
	},
	{
		name: "root path length one above an intermediate", want: true, goWant: true,
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			return threeLevels(t, k, pathLen(caTemplate("root"), 1), caTemplate("inter"), leafTemplate("leaf"))
		},
	},
	{
		name: "intermediate path length zero above another intermediate",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			rootKey, upperKey, lowerKey := k(t), k(t), k(t)
			root := issueCert(t, caTemplate("root"), nil, rootKey.Public(), rootKey)
			upper := issueCert(t, pathLen(caTemplate("upper"), 0), root, upperKey.Public(), rootKey)
			lower := issueCert(t, caTemplate("lower"), upper, lowerKey.Public(), upperKey)
			leaf := issueCert(t, leafTemplate("leaf"), lower, k(t).Public(), lowerKey)
			return chainUnderTest{leaf: leaf, roots: []*x509.Certificate{root}, intermediates: []*x509.Certificate{upper, lower}}
		},
	},
	{
		name: "intermediate anchor with path length zero above the leaf", want: true, goWant: true,
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			c := threeLevels(t, k, pathLen(caTemplate("root"), 1), pathLen(caTemplate("inter"), 0), leafTemplate("leaf"))
			c.roots = append(c.roots, c.intermediates...)
			return c
		},
	},
	{
		name: "intermediate anchor with path length zero above another intermediate", errContains: "allows at most 0",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			rootKey, upperKey, lowerKey := k(t), k(t), k(t)
			root := issueCert(t, caTemplate("root"), nil, rootKey.Public(), rootKey)
			upper := issueCert(t, pathLen(caTemplate("upper"), 0), root, upperKey.Public(), rootKey)
			lower := issueCert(t, caTemplate("lower"), upper, lowerKey.Public(), upperKey)
			leaf := issueCert(t, leafTemplate("leaf"), lower, k(t).Public(), lowerKey)
			return chainUnderTest{leaf: leaf, roots: []*x509.Certificate{upper}, intermediates: []*x509.Certificate{lower}}
		},
	},
	{
		name: "root without path length above two intermediates", want: true, goWant: true,
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			rootKey, upperKey, lowerKey := k(t), k(t), k(t)
			root := issueCert(t, caTemplate("root"), nil, rootKey.Public(), rootKey)
			upper := issueCert(t, caTemplate("upper"), root, upperKey.Public(), rootKey)
			lower := issueCert(t, caTemplate("lower"), upper, lowerKey.Public(), upperKey)
			leaf := issueCert(t, leafTemplate("leaf"), lower, k(t).Public(), lowerKey)
			return chainUnderTest{leaf: leaf, roots: []*x509.Certificate{root}, intermediates: []*x509.Certificate{upper, lower}}
		},
	},
	{
		name: "intermediate key usage without cert sign",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			inter := caTemplate("inter")
			inter.KeyUsage = x509.KeyUsageDigitalSignature
			return threeLevels(t, k, caTemplate("root"), inter, leafTemplate("leaf"))
		},
	},
	{
		name: "root is not a CA",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			root := caTemplate("root")
			root.IsCA = false
			return threeLevels(t, k, root, caTemplate("inter"), leafTemplate("leaf"))
		},
	},
	{
		name: "unhandled critical extension in the leaf",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			return threeLevels(t, k, caTemplate("root"), caTemplate("inter"), criticalExtension(leafTemplate("leaf")))
		},
	},
	{
		name: "unhandled critical extension in the intermediate",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			return threeLevels(t, k, caTemplate("root"), criticalExtension(caTemplate("inter")), leafTemplate("leaf"))
		},
	},
	{
		name: "name constraints in the intermediate", want: false, goWant: true,
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			inter := caTemplate("inter")
			inter.PermittedDNSDomains = []string{"example.com"}
			return threeLevels(t, k, caTemplate("root"), inter, leafTemplate("leaf"))
		},
	},
	{
		name: "unsupported name constraints in the intermediate", want: false, goWant: true,
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			inter := caTemplate("inter")
			inter.ExtraExtensions = []pkix.Extension{directoryNameConstraints(t)}
			return threeLevels(t, k, caTemplate("root"), inter, leafTemplate("leaf"))
		},
	},
	{
		name: "unsupported name constraints in the root", want: false, goWant: true,
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			root := caTemplate("root")
			root.ExtraExtensions = []pkix.Extension{directoryNameConstraints(t)}
			return threeLevels(t, k, root, caTemplate("inter"), leafTemplate("leaf"))
		},
	},
	{
		name: "critical unsupported name constraints in the intermediate",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			ext := directoryNameConstraints(t)
			ext.Critical = true
			inter := caTemplate("inter")
			inter.ExtraExtensions = []pkix.Extension{ext}
			return threeLevels(t, k, caTemplate("root"), inter, leafTemplate("leaf"))
		},
	},
	{
		name: "leaf extended key usage does not allow the usage",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			c := threeLevels(t, k, caTemplate("root"), caTemplate("inter"), leafTemplate("leaf"))
			c.keyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			return c
		},
	},
	{
		name: "intermediate extended key usage narrows the usage",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			inter := caTemplate("inter")
			inter.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			c := threeLevels(t, k, caTemplate("root"), inter, leafTemplate("leaf"))
			c.keyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			return c
		},
	},
	{
		name: "intermediate signed by another key with the root name",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			rootKey, otherKey, interKey := k(t), k(t), k(t)
			root := issueCert(t, caTemplate("root"), nil, rootKey.Public(), rootKey)
			inter := issueCert(t, caTemplate("inter"), caTemplate("root"), interKey.Public(), otherKey)
			leaf := issueCert(t, leafTemplate("leaf"), inter, k(t).Public(), interKey)
			return chainUnderTest{leaf: leaf, roots: []*x509.Certificate{root}, intermediates: []*x509.Certificate{inter}}
		},
	},
	{
		name: "leaf signed with ECDSA and SHA-1 by a classical intermediate", errContains: "insecure algorithm",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			rootKey, interKey := k(t), ecdsaKey(t)
			root := issueCert(t, caTemplate("root"), nil, rootKey.Public(), rootKey)
			inter := issueCert(t, caTemplate("inter"), root, interKey.Public(), rootKey)
			leafTpl := leafTemplate("leaf")
			leafTpl.SignatureAlgorithm = x509.ECDSAWithSHA1
			leaf := issueCert(t, leafTpl, inter, ecdsaKey(t).Public(), interKey)
			return chainUnderTest{leaf: leaf, roots: []*x509.Certificate{root}, intermediates: []*x509.Certificate{inter}}
		},
	},
	{
		name: "leaf signed with ECDSA and SHA-256 by a classical intermediate", want: true, goWant: true,
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			rootKey, interKey := k(t), ecdsaKey(t)
			root := issueCert(t, caTemplate("root"), nil, rootKey.Public(), rootKey)
			inter := issueCert(t, caTemplate("inter"), root, interKey.Public(), rootKey)
			leafTpl := leafTemplate("leaf")
			leafTpl.SignatureAlgorithm = x509.ECDSAWithSHA256
			leaf := issueCert(t, leafTpl, inter, ecdsaKey(t).Public(), interKey)
			return chainUnderTest{leaf: leaf, roots: []*x509.Certificate{root}, intermediates: []*x509.Certificate{inter}}
		},
	},
	{
		name: "cross signed loop without a root",
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			keyA, keyB, rootKey := k(t), k(t), k(t)
			a := issueCert(t, caTemplate("A"), caTemplate("B"), keyA.Public(), keyB)
			b := issueCert(t, caTemplate("B"), caTemplate("A"), keyB.Public(), keyA)
			root := issueCert(t, caTemplate("root"), nil, rootKey.Public(), rootKey)
			leaf := issueCert(t, leafTemplate("leaf"), caTemplate("A"), k(t).Public(), keyA)
			return chainUnderTest{leaf: leaf, roots: []*x509.Certificate{root}, intermediates: []*x509.Certificate{a, b}}
		},
	},
	{
		name: "leaf is a root", want: true, goWant: true,
		build: func(t *testing.T, k func(*testing.T) crypto.Signer) chainUnderTest {
			key := k(t)
			leaf := issueCert(t, leafTemplate("leaf"), nil, key.Public(), key)
			return chainUnderTest{leaf: leaf, roots: []*x509.Certificate{leaf}}
		},
	},
}

func TestVerifyChainRules(t *testing.T) {
	for _, kind := range keyKinds {
		for _, rc := range ruleCases {
			t.Run(kind.name+"/"+rc.name, func(t *testing.T) {
				c := rc.build(t, kind.newKey)
				keyUsages := c.keyUsages
				if keyUsages == nil {
					keyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
				}

				_, err := pkixext.VerifyChain(c.leaf, pkixext.VerifyOptions{
					Roots: c.roots, Intermediates: c.intermediates, KeyUsages: keyUsages,
				})
				require.Equal(t, rc.want, err == nil, "VerifyChain: %v", err)
				if rc.errContains != "" {
					require.ErrorContains(t, err, rc.errContains)
				}

				if kind.external {
					return
				}
				roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
				for _, cert := range c.roots {
					roots.AddCert(cert)
				}
				for _, cert := range c.intermediates {
					intermediates.AddCert(cert)
				}
				_, err = c.leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: keyUsages})
				require.Equal(t, rc.goWant, err == nil, "x509.Verify: %v", err)
			})
		}
	}
}

// verifyWithin runs VerifyChain and fails the test if it does not return within the limit.
func verifyWithin(t *testing.T, limit time.Duration, leaf *x509.Certificate, opts pkixext.VerifyOptions) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := pkixext.VerifyChain(leaf, opts)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
		t.Fatalf("VerifyChain did not stop within %v", limit)
		return nil
	}
}

// TestVerifyChainSkipsRepeatedIntermediates gives VerifyChain intermediates with the same name and
// key, which all sign each other, and no path to the root. The check of name and key ends the search
// before the signature check limit.
func TestVerifyChainSkipsRepeatedIntermediates(t *testing.T) {
	for _, kind := range keyKinds {
		t.Run(kind.name, func(t *testing.T) {
			meshKey, rootKey := kind.newKey(t), kind.newKey(t)
			root := issueCert(t, caTemplate("root"), nil, rootKey.Public(), rootKey)
			var mesh []*x509.Certificate
			for range 9 {
				mesh = append(mesh, issueCert(t, caTemplate("mesh"), nil, meshKey.Public(), meshKey))
			}
			leaf := issueCert(t, leafTemplate("leaf"), caTemplate("mesh"), kind.newKey(t).Public(), meshKey)

			err := verifyWithin(t, 30*time.Second, leaf, verifyOpts([]*x509.Certificate{root}, mesh...))
			require.ErrorContains(t, err, "unknown authority")
			require.NotContains(t, err.Error(), "Signature check limit")
		})
	}
}

// TestVerifyChainLimitsSignatureChecks gives VerifyChain layers of intermediates. Each layer has
// several certificates with the same name and key, issued by the next layer, and the last layer has
// no root. The number of paths is the width to the power of the depth, so only a limit on the
// signature checks stops the search.
func TestVerifyChainLimitsSignatureChecks(t *testing.T) {
	const depth, width = 7, 4
	for _, kind := range keyKinds {
		t.Run(kind.name, func(t *testing.T) {
			rootKey := kind.newKey(t)
			root := issueCert(t, caTemplate("root"), nil, rootKey.Public(), rootKey)
			keys := make([]crypto.Signer, depth+2)
			for i := range keys {
				keys[i] = kind.newKey(t)
			}
			name := func(level int) string { return fmt.Sprintf("layer-%d", level) }
			var intermediates []*x509.Certificate
			for level := 1; level <= depth; level++ {
				for range width {
					intermediates = append(intermediates,
						issueCert(t, caTemplate(name(level)), caTemplate(name(level+1)), keys[level].Public(), keys[level+1]))
				}
			}
			leaf := issueCert(t, leafTemplate("leaf"), caTemplate(name(1)), kind.newKey(t).Public(), keys[1])

			err := verifyWithin(t, 30*time.Second, leaf, verifyOpts([]*x509.Certificate{root}, intermediates...))
			require.ErrorContains(t, err, "Signature check limit")
		})
	}
}

// TestVerifyChainTriesMatchingKeyIDFirst puts more than 100 intermediates with the issuer name and
// another SubjectKeyId before the real issuer. The real issuer matches the AuthorityKeyId of the
// leaf, so it is tried first and the limit is not reached.
func TestVerifyChainTriesMatchingKeyIDFirst(t *testing.T) {
	for _, kind := range keyKinds {
		t.Run(kind.name, func(t *testing.T) {
			rootKey, decoyKey, interKey := kind.newKey(t), kind.newKey(t), kind.newKey(t)
			root := issueCert(t, caTemplate("root"), nil, rootKey.Public(), rootKey)
			var intermediates []*x509.Certificate
			for i := range 101 {
				tpl := caTemplate("inter")
				tpl.SubjectKeyId = []byte(fmt.Sprintf("decoy-%d", i))
				intermediates = append(intermediates, issueCert(t, tpl, root, decoyKey.Public(), rootKey))
			}
			inter := issueCert(t, caTemplate("inter"), root, interKey.Public(), rootKey)
			intermediates = append(intermediates, inter)
			leaf := issueCert(t, leafTemplate("leaf"), inter, kind.newKey(t).Public(), interKey)

			require.NoError(t, verifyWithin(t, 30*time.Second, leaf, verifyOpts([]*x509.Certificate{root}, intermediates...)))
		})
	}
}

// TestVerifyChainKeepsChainsFoundBeforeLimit gives a root that issued the leaf, and layers of
// intermediates that use up the signature checks. The chain to the root is still returned.
func TestVerifyChainKeepsChainsFoundBeforeLimit(t *testing.T) {
	const depth, width = 7, 4
	for _, kind := range keyKinds {
		t.Run(kind.name, func(t *testing.T) {
			keys := make([]crypto.Signer, depth+2)
			for i := range keys {
				keys[i] = kind.newKey(t)
			}
			name := func(level int) string { return fmt.Sprintf("layer-%d", level) }
			root := issueCert(t, caTemplate(name(1)), nil, keys[1].Public(), keys[1])
			var intermediates []*x509.Certificate
			for level := 1; level <= depth; level++ {
				for range width {
					intermediates = append(intermediates,
						issueCert(t, caTemplate(name(level)), caTemplate(name(level+1)), keys[level].Public(), keys[level+1]))
				}
			}
			leaf := issueCert(t, leafTemplate("leaf"), caTemplate(name(1)), kind.newKey(t).Public(), keys[1])

			chains, err := pkixext.VerifyChain(leaf, verifyOpts([]*x509.Certificate{root}, intermediates...))
			require.NoError(t, err)
			require.Equal(t, []*x509.Certificate{leaf, root}, chains[0])
		})
	}
}

// TestVerifyChainSkipsRootRepeatingAnIntermediate gives a root with the subject and key of an
// intermediate. The root is not added above that intermediate.
func TestVerifyChainSkipsRootRepeatingAnIntermediate(t *testing.T) {
	for _, kind := range keyKinds {
		t.Run(kind.name, func(t *testing.T) {
			key := kind.newKey(t)
			inter := issueCert(t, caTemplate("A"), nil, key.Public(), key)
			root := issueCert(t, caTemplate("A"), nil, key.Public(), key)
			leaf := issueCert(t, leafTemplate("leaf"), caTemplate("A"), kind.newKey(t).Public(), key)

			chains, err := pkixext.VerifyChain(leaf, verifyOpts([]*x509.Certificate{root}, inter))
			require.NoError(t, err)
			require.Equal(t, [][]*x509.Certificate{{leaf, root}}, chains)
		})
	}
}

// TestVerifyChainComparesSubjectAltName gives two intermediates with the same subject and key. With
// different SubjectAltName values, a path may go through both; with the same value it may not.
func TestVerifyChainComparesSubjectAltName(t *testing.T) {
	for _, kind := range keyKinds {
		for _, tc := range []struct {
			name     string
			upperSAN string
			chains   int
		}{
			{name: "different", upperSAN: "two.example", chains: 2},
			{name: "same", upperSAN: "one.example", chains: 1},
		} {
			t.Run(kind.name+"/"+tc.name, func(t *testing.T) {
				key, rootKey := kind.newKey(t), kind.newKey(t)
				root := issueCert(t, caTemplate("root"), nil, rootKey.Public(), rootKey)
				lowerTpl := caTemplate("A")
				lowerTpl.DNSNames = []string{"one.example"}
				lower := issueCert(t, lowerTpl, nil, key.Public(), key)
				upperTpl := caTemplate("A")
				upperTpl.DNSNames = []string{tc.upperSAN}
				upper := issueCert(t, upperTpl, root, key.Public(), rootKey)
				leaf := issueCert(t, leafTemplate("leaf"), caTemplate("A"), kind.newKey(t).Public(), key)

				chains, err := pkixext.VerifyChain(leaf, verifyOpts([]*x509.Certificate{root}, lower, upper))
				require.NoError(t, err)
				require.Len(t, chains, tc.chains)
			})
		}
	}
}

// TestSPKIRejectsTrailingData appends one byte to the SPKI of a registered scheme. The key must no
// longer be recognized or parsed.
func TestSPKIRejectsTrailingData(t *testing.T) {
	for _, kind := range keyKinds {
		if !kind.external {
			continue
		}
		t.Run(kind.name, func(t *testing.T) {
			spki := marshalSPKI(t, kind.newKey(t).Public())
			require.True(t, pkixext.IsExternalPublicKey(spki))
			_, err := pkixext.ParsePKIXPublicKey(spki)
			require.NoError(t, err)

			trailing := append(slices.Clone(spki), 0)
			require.False(t, pkixext.IsExternalPublicKey(trailing))
			_, err = pkixext.ParsePKIXPublicKey(trailing)
			require.ErrorIs(t, err, pkixext.ErrNotExternal)
		})
	}
}
