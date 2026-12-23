/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package falcon_test

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
	"github.com/open-quantum-safe/liboqs-go/oqs"
	"github.com/stretchr/testify/require"
)

// ctrDRBG is the AES-256 CTR DRBG of the NIST PQC KAT generator (rng.c), without personalization.
type ctrDRBG struct {
	key [32]byte
	v   [16]byte
}

func newCTRDRBG(entropy []byte) *ctrDRBG {
	d := &ctrDRBG{}
	d.update(entropy)
	return d
}

func (d *ctrDRBG) incrementV() {
	for j := 15; j >= 0; j-- {
		d.v[j]++
		if d.v[j] != 0 {
			return
		}
	}
}

func (d *ctrDRBG) update(provided []byte) {
	block, err := aes.NewCipher(d.key[:])
	if err != nil {
		panic(err)
	}
	var temp [48]byte
	for i := 0; i < 3; i++ {
		d.incrementV()
		block.Encrypt(temp[16*i:], d.v[:])
	}
	for i := range provided {
		temp[i] ^= provided[i]
	}
	copy(d.key[:], temp[:32])
	copy(d.v[:], temp[32:])
}

func (d *ctrDRBG) read(out []byte) {
	block, err := aes.NewCipher(d.key[:])
	if err != nil {
		panic(err)
	}
	var b [16]byte
	for len(out) > 0 {
		d.incrementV()
		block.Encrypt(b[:], d.v[:])
		out = out[copy(out, b[:]):]
	}
	d.update(nil)
}

// liboqsKATs are the SHA-256 values of the kat_sig output in tests/KATs/sig/kats.json of liboqs
// 0.16.0: "single" covers count 0, "all" covers counts 0 to 99.
var liboqsKATs = []struct {
	ps          falcon.ParameterSet
	header      byte
	single, all string
}{
	{falcon.Falcon512, 0x29,
		"da27fe8a462de7307ddf1f9b00072a457d9c5b14e838c148fbe2662094b9a2ca",
		"f4f23c1153682007d5dec02c35e47061c17900fcf0adb3fd0437f1988fa13655"},
	{falcon.Falcon1024, 0x2A,
		"e699d88eb214fef30597385f40814baeb84ac505d5f05f5c257b0726fc4530b8",
		"46f9682ebf6fd31bae60c3191ed1a6c56aa09fb4945a266f86732a90c6c4db67"},
	{falcon.FalconPadded512, 0,
		"91842d41138e7cfaf6e2e8f12a03c3b3411302255121e4d07d02f91a003c0395",
		"362ecc0537ca1fe25143fb7ccb04de8ee7703469d13ebcf311ab124a5c374a65"},
	{falcon.FalconPadded1024, 0,
		"ddcc5683293388249e6fe85e992ea19d0986d34e060a44f82bc3db524a8c8390",
		"907a4931ddc2ce8360478a45f1bffededd6a04015b00233ecd851a62ecba06c1"},
}

// nistRound3KATs are the SHA-256 values of the KAT/falcon512-KAT.rsp and KAT/falcon1024-KAT.rsp
// files of the Falcon round 3 submission. The round 3 KATs cover only the unpadded sets: the NIST
// API packs the signature without padding.
var nistRound3KATs = []struct {
	ps     falcon.ParameterSet
	header byte
	sha256 string
}{
	{falcon.Falcon512, 0x29, "dd75c946fdedef4ec46a2bee7e10c65c9126f1a839b9ced6921fd45f7354b5cd"},
	{falcon.Falcon1024, 0x2A, "036a0bf5260573cec44977284dfef756cd1143db9961b981bd1fb55828acb20d"},
}

// signedMessage is combine_message_signature of liboqs tests/kat_sig.c. Unpadded Falcon uses the
// NIST round 3 layout: signature length minus the nonce (2 bytes, big endian), nonce, message,
// header byte, compressed signature. Padded Falcon uses signature || message.
func signedMessage(header byte, msg, sig []byte) []byte {
	if header == 0 {
		return append(append([]byte{}, sig...), msg...)
	}
	sm := binary.BigEndian.AppendUint16(nil, uint16(len(sig)-40))
	sm = append(sm, sig[1:41]...)
	sm = append(sm, msg...)
	sm = append(sm, header)
	return append(sm, sig[41:]...)
}

// katOutput returns the KAT records of counts 0 to count-1 in the NIST .rsp layout, as liboqs
// kat_sig prints them. It replaces the process-wide liboqs RNG while it runs, so the tests that
// call it must not run in parallel.
func katOutput(t *testing.T, ps falcon.ParameterSet, header byte, count int) []byte {
	entropy := make([]byte, 48)
	for i := range entropy {
		entropy[i] = byte(i)
	}
	rng := newCTRDRBG(entropy)
	require.NoError(t, oqs.RandomBytesCustomAlgorithm(func(out []byte, n int) { rng.read(out[:n]) }))
	t.Cleanup(func() { require.NoError(t, oqs.RandomBytesSwitchAlgorithm("system")) })

	hexUpper := func(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }
	var out bytes.Buffer
	for i := 0; i < count; i++ {
		seed := make([]byte, 48)
		rng.read(seed)
		msg := make([]byte, 33*(i+1))
		rng.read(msg)
		fmt.Fprintf(&out, "count = %d\nseed = %s\nmlen = %d\nmsg = %s\n", i, hexUpper(seed), len(msg), hexUpper(msg))

		saved := rng
		rng = newCTRDRBG(seed)
		sk, err := falcon.GenerateKey(ps)
		require.NoError(t, err)
		fmt.Fprintf(&out, "pk = %s\nsk = %s\n", hexUpper(sk.PublicKey().Bytes()), hexUpper(sk.Bytes()))
		sig, err := sk.Sign(nil, msg, nil)
		require.NoError(t, err)
		sm := signedMessage(header, msg, sig)
		fmt.Fprintf(&out, "smlen = %d\nsm = %s\n", len(sm), hexUpper(sm))
		if i != count-1 {
			out.WriteString("\n")
		}
		require.NoError(t, falcon.Verify(sk.PublicKey(), msg, sig))
		rng = saved
	}
	return out.Bytes()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestFalconLiboqsKAT(t *testing.T) {
	for _, kat := range liboqsKATs {
		t.Run(kat.ps.Name+"/single", func(t *testing.T) {
			require.Equal(t, kat.single, sha256Hex(katOutput(t, kat.ps, kat.header, 1)))
		})
		t.Run(kat.ps.Name+"/all", func(t *testing.T) {
			if testing.Short() {
				t.Skip("100 vectors per set")
			}
			require.Equal(t, kat.all, sha256Hex(katOutput(t, kat.ps, kat.header, 100)))
		})
	}
}

// TestFalconNISTRound3KAT rebuilds the whole KAT file of the round 3 submission (header line,
// empty line, records, and an empty last line) and compares its SHA-256 with the official one.
func TestFalconNISTRound3KAT(t *testing.T) {
	if testing.Short() {
		t.Skip("100 vectors per set")
	}
	for _, kat := range nistRound3KATs {
		t.Run(kat.ps.Name, func(t *testing.T) {
			file := append([]byte("# "+kat.ps.Name+"\n\n"), katOutput(t, kat.ps, kat.header, 100)...)
			require.Equal(t, kat.sha256, sha256Hex(append(file, '\n')))
		})
	}
}
