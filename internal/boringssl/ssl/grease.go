// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/handshake.cc in NaiveProxy v154.0.8037.49-5.

package ssl

const (
	greaseCipher = iota
	greaseGroup
	greaseExtension1
	greaseExtension2
	greaseVersion
	greaseTicketExtension
	greaseECHConfigID
	greaseSignatureAlgorithm
)

func (h *handshake) greaseIndexToValue(index int) uint16 {
	v := uint16(h.greaseSeed[index]&0xf0 | 0x0a)
	return v | v<<8
}

func (h *handshake) greaseValue(index int) uint16 {
	v := h.greaseIndexToValue(index)
	if index == greaseExtension2 && v == h.greaseIndexToValue(greaseExtension1) {
		v ^= 0x1010
	}
	return v
}
