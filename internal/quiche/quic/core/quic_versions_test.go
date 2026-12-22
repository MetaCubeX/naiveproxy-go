package core

import (
	"bytes"
	"reflect"
	"testing"
)

func TestVersionLabelsAndNegotiation(t *testing.T) {
	labels := []uint32{0x6b3343cf, 1, 0xff00001d, 0x51303436}
	versions := supportedVersions()
	for i, v := range versions {
		if label, err := createQuicVersionLabel(v, NewQuicheRandom(bytes.NewReader(nil))); err != nil || label != labels[i] || parseQuicVersionLabel(labels[i]) != v {
			t.Fatalf("version %d label %#x", v, labels[i])
		}
	}
	grease, err := createQuicVersionLabel(versionReservedForNegotiation, NewQuicheRandom(bytes.NewReader([]byte{0x0f, 0x11, 0x23, 0xff})))
	if err != nil || grease != 0xfa2a1a0a || parseQuicVersionLabel(grease).isKnown() {
		t.Fatalf("GREASE %#x: %v", grease, err)
	}
	if _, err = createQuicVersionLabel(versionReservedForNegotiation, NewQuicheRandom(bytes.NewReader(nil))); err == nil {
		t.Fatal("missing entropy for GREASE")
	}
	offered := []uint32{grease, 1, 0x6b3343cf, 1, 0, 0x50524f58}
	if got := parseQuicVersionLabelVector(offered); !reflect.DeepEqual(got, []parsedQuicVersion{versionRFCv1, versionRFCv2, versionRFCv1}) {
		t.Fatal(got)
	}
	if s := parsedQuicVersionVectorToString(versions[:], ",", 1); s != "RFCv2,RFCv1,..." {
		t.Fatal(s)
	}
	if s := quicVersionLabelVectorToString(labels, "/", 1); s != "6b3343cf/00000001/..." {
		t.Fatal(s)
	}
	if s := parsedQuicVersionVectorToString(versions[:], ",", 3); s != "RFCv2,RFCv1,draft29,Q046" {
		t.Fatal(s)
	}
	for _, test := range []struct {
		label    uint32
		expected bool
	}{
		{0x51303432, false}, {0x51303433, true}, {0x51303438, true}, {0x51303439, false},
		{0x54303437, false}, {0x54303438, true},
		{0xff00000a, false}, {0xff00000b, true}, {0xff000015, true}, {0xff000016, false},
	} {
		if quicVersionLabelUses4BitConnectionIDLength(test.label) != test.expected {
			t.Fatalf("connection ID length for %#x", test.label)
		}
	}
	if err = validateChosenVersion(1, versionRFCv1); err != nil {
		t.Fatal(err)
	}
	if err = validateChosenVersion(0x51303436, versionRFCv1); err == nil || err.Error() != "Detected version mismatch: version_information contained Q046 instead of RFCv1" {
		t.Fatal(err)
	}
	if err = validateServerVersions(nil, versionRFCv1, nil); err != nil {
		t.Fatal(err)
	}
	if err = validateServerVersions(offered, versionRFCv2, versions[:]); err != nil {
		t.Fatal(err)
	}
	if err = validateServerVersions(offered, versionRFCv1, versions[:]); err == nil || err.Error() != "Downgrade attack detected: used RFCv1 but ServerVersions(6)[fa2a1a0a,00000001,6b3343cf,00000001,0,PROX] ClientOriginalVersions(4)[RFCv2,RFCv1,draft29,Q046]" {
		t.Fatal(err)
	}
	if err = validateServerVersions([]uint32{grease}, versionRFCv1, versions[:]); err == nil {
		t.Fatal("accepted a server version list with no common version")
	}
}

func TestConnectionIDLengthValidForVersion(t *testing.T) {
	for _, tc := range []struct {
		version parsedQuicVersion
		lo, hi  int
	}{
		{versionUnsupported, 0, 255}, {versionReservedForNegotiation, 0, 255}, {versionQ046, 8, 8},
		{versionDraft29, 0, 20}, {versionRFCv1, 0, 20}, {versionRFCv2, 0, 20},
	} {
		for n := 0; n <= 256; n++ {
			cid := connectionID(make([]byte, n))
			if isConnectionIDValidForVersion(cid, tc.version) != (n >= tc.lo && n <= tc.hi) {
				t.Fatalf("version %d length %d", tc.version, n)
			}
		}
	}
}
