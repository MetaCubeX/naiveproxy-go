// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_versions.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"math/bits"
	"strings"
)

// ParsedQuicVersion contains just the transport version in this revision.
// Keep it distinct from the four-byte version label on the wire.
type parsedQuicVersion int32

const (
	versionUnsupported            parsedQuicVersion = 0
	versionQ046                   parsedQuicVersion = 46
	versionDraft29                parsedQuicVersion = 73
	versionRFCv1                  parsedQuicVersion = 80
	versionRFCv2                  parsedQuicVersion = 82
	versionReservedForNegotiation parsedQuicVersion = 999
)

// net/quic/quic_context.h fixes SupportedQuicVersionForProxying to RFC v1.
const supportedQuicVersionForProxying = versionRFCv1

func supportedVersions() [4]parsedQuicVersion {
	return [4]parsedQuicVersion{versionRFCv2, versionRFCv1, versionDraft29, versionQ046}
}

func createRandomVersionLabelForNegotiation(random *QuicheRandom) (uint32, error) {
	// quic_disable_version_negotiation_grease_randomness defaults to false.
	if random == nil {
		random = NewQuicheRandom(nil)
	}
	result, err := random.randUint32()
	if err != nil {
		return 0, err
	}
	result &= 0xf0f0f0f0
	result |= 0x0a0a0a0a
	return result, nil
}

func (v parsedQuicVersion) isKnown() bool                { return v != versionUnsupported }
func (v parsedQuicVersion) isIETFQuic() bool             { return v > versionQ046 }
func (v parsedQuicVersion) usesLegacyTLSExtension() bool { return v == versionDraft29 }
func (v parsedQuicVersion) usesV2PacketTypes() bool      { return v == versionRFCv2 }

func makeVersionLabel(a, b, c, d uint8) uint32 {
	return MakeQuicTag(d, c, b, a)
}

// Only ReservedForNegotiation reads from the random source.
func createQuicVersionLabel(parsedVersion parsedQuicVersion, random *QuicheRandom) (uint32, error) {
	if parsedVersion == versionRFCv2 {
		return makeVersionLabel(0x6b, 0x33, 0x43, 0xcf), nil
	} else if parsedVersion == versionRFCv1 {
		return makeVersionLabel(0x00, 0x00, 0x00, 0x01), nil
	} else if parsedVersion == versionDraft29 {
		return makeVersionLabel(0xff, 0x00, 0x00, 29), nil
	} else if parsedVersion == versionQ046 {
		return makeVersionLabel('Q', '0', '4', '6'), nil
	} else if parsedVersion == versionReservedForNegotiation {
		return createRandomVersionLabelForNegotiation(random)
	}
	return 0, nil
}

func parseQuicVersionLabel(versionLabel uint32) parsedQuicVersion {
	for _, version := range supportedVersions() {
		if label, _ := createQuicVersionLabel(version, nil); versionLabel == label {
			return version
		}
	}
	return versionUnsupported
}

func parseQuicVersionLabelVector(versionLabels []uint32) []parsedQuicVersion {
	var parsedVersions []parsedQuicVersion
	for _, versionLabel := range versionLabels {
		parsedVersion := parseQuicVersionLabel(versionLabel)
		if parsedVersion.isKnown() {
			parsedVersions = append(parsedVersions, parsedVersion)
		}
	}
	return parsedVersions
}

func quicVersionLabelToString(versionLabel uint32) string {
	return quicTagToString(bits.ReverseBytes32(versionLabel))
}

func quicVersionLabelVectorToString(versionLabels []uint32, separator string, skipAfterNthVersion int) string {
	var result strings.Builder
	for i, versionLabel := range versionLabels {
		if i != 0 {
			result.WriteString(separator)
		}
		if i > skipAfterNthVersion {
			result.WriteString("...")
			break
		}
		result.WriteString(quicVersionLabelToString(versionLabel))
	}
	return result.String()
}

func parsedQuicVersionToString(version parsedQuicVersion) string {
	if version == versionUnsupported {
		return "0"
	} else if version == versionRFCv2 {
		return "RFCv2"
	} else if version == versionRFCv1 {
		return "RFCv1"
	} else if version == versionDraft29 {
		return "draft29"
	}
	label, _ := createQuicVersionLabel(version, nil)
	return quicVersionLabelToString(label)
}

func parsedQuicVersionVectorToString(versions []parsedQuicVersion, separator string, skipAfterNthVersion int) string {
	var result strings.Builder
	for i, version := range versions {
		if i != 0 {
			result.WriteString(separator)
		}
		if i > skipAfterNthVersion {
			result.WriteString("...")
			break
		}
		result.WriteString(parsedQuicVersionToString(version))
	}
	return result.String()
}

func quicVersionLabelUses4BitConnectionIDLength(versionLabel uint32) bool {
	for c := uint8('3'); c <= '8'; c++ {
		if versionLabel == makeVersionLabel('Q', '0', '4', c) {
			return true
		}
	}
	if versionLabel == makeVersionLabel('T', '0', '4', '8') {
		return true
	}
	for draftNumber := uint8(11); draftNumber <= 21; draftNumber++ {
		if versionLabel == makeVersionLabel(0xff, 0x00, 0x00, draftNumber) {
			return true
		}
	}
	return false
}

func alpnForVersion(parsedVersion parsedQuicVersion) string {
	if parsedVersion == versionRFCv2 {
		return "h3"
	} else if parsedVersion == versionRFCv1 {
		return "h3"
	} else if parsedVersion == versionDraft29 {
		return "h3-29"
	}
	return "h3-" + parsedQuicVersionToString(parsedVersion)
}
