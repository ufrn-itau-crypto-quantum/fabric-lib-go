/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package falcon_test

import (
	"testing"

	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
	"github.com/stretchr/testify/require"
)

// The codepoints are the ones of oqs-provider (ALGORITHMS.md), pinned as literals.
func TestFalconTLSCodepoints(t *testing.T) {
	require.Equal(t, uint16(0xfed7), falcon.TLSCodepoint(falcon.Falcon512))
	require.Equal(t, uint16(0xfeda), falcon.TLSCodepoint(falcon.Falcon1024))
	require.Equal(t, uint16(0xfedc), falcon.TLSCodepoint(falcon.FalconPadded512))
	require.Equal(t, uint16(0xfedf), falcon.TLSCodepoint(falcon.FalconPadded1024))
	require.Zero(t, falcon.TLSCodepoint(falcon.ParameterSet{Name: "Falcon-768"}))
}
