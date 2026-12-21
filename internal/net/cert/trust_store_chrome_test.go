package cert

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/base/version_info"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
)

func TestCompiledChromeRootStoreData(t *testing.T) {
	var compiled chromeRootStoreData
	if !compiled.createFromCompiledRootStore() {
		t.Fatal("could not parse the compiled trust anchors")
	}
	for i, anchor := range compiled.trustAnchors {
		if &anchor.certificate.Cert[0] != &chromeRootCertList[i].rootCertDER[0] {
			t.Fatalf("copied static DER for anchor %d", i)
		}
	}

	roots := compiledRoots(t)
	var rows []chromeRootCertInfo
	for i := 0; i < 4; i++ {
		rows = append(rows, chromeRootCertInfo{rootCertDER: roots[i], enforceAnchorExpiry: i&1 != 0,
			enforceAnchorConstraints: i&2 != 0})
	}
	var data chromeRootStoreData
	if !data.init(rows, false, 42) || len(data.trustAnchors) != 4 {
		t.Fatal("could not parse the trust anchors")
	}
	var store trustStoreChrome
	store.init(&data)
	if store.version != 42 || &data.trustAnchors[0].certificate.Cert[0] == &roots[0][0] {
		t.Fatal("lost the supplied version or retained a non-static buffer")
	}
	for i, anchor := range data.trustAnchors {
		trust := store.anchors.GetTrust(anchor.certificate)
		if !trust.IsTrustAnchor() || trust.EnforceAnchorExpiry != (i&1 != 0) ||
			trust.EnforceAnchorConstraints != (i&2 != 0) {
			t.Fatalf("incorrect trust for row %d: %+v", i, trust)
		}
	}

	badConstraint := chromeRootCertInfo{rootCertDER: roots[4], constraints: []staticChromeRootCertConstraints{{minVersion: "01.0"}}}
	for _, bad := range [][]chromeRootCertInfo{nil, append(rows[:len(rows):len(rows)], chromeRootCertInfo{rootCertDER: []byte{1}}), append(rows, badConstraint)} {
		var badData chromeRootStoreData
		if badData.init(bad, true, 0) || len(badData.trustAnchors) != 0 {
			t.Fatal("partially initialized a bad compiled store")
		}
	}
}

func TestChromeAnchorExtraData(t *testing.T) {
	roots := compiledRoots(t)
	rows := []chromeRootCertInfo{
		{rootCertDER: roots[0], crsRootID: 1},
		{rootCertDER: roots[1], constraints: []staticChromeRootCertConstraints{{minVersion: "150", maxVersionExclusive: "156", sctNotAfter: 100}}},
		{rootCertDER: roots[0], crsRootID: 3},
		{rootCertDER: roots[2]},
	}
	var data chromeRootStoreData
	if !data.init(rows, false, 42) {
		t.Fatal("could not parse test anchors")
	}
	var store trustStoreChrome
	store.init(&data)
	entries := store.anchorExtraData
	if len(entries) != 2 || bytes.Compare(entries[0].der, entries[1].der) >= 0 {
		t.Fatal("expected two distinct keys in DER order")
	}
	anchors := data.trustAnchors
	i, ok := store.findAnchorData(roots[0])
	if !ok || &entries[i].der[0] != &anchors[0].certificate.Cert[0] ||
		store.getCRSRootIDForClassicalCert(anchors[2].certificate) != 3 {
		t.Fatal("a duplicate must preserve the first DER view and replace its value")
	}
	if got := store.getConstraintsForClassicalCert(anchors[1].certificate); len(got) != 1 ||
		got[0].minVersion.CompareTo(base.NewVersion("150")) != 0 {
		t.Fatal("lost constraints on an anchor without a CRS root ID")
	}
	anchors[1].constraints[0].minVersion[0] = 1
	anchors[1].constraints[0].maxVersionExclusive[0] = 2
	anchors[1].constraints[0].sctNotAfter = 3
	got := store.getConstraintsForClassicalCert(anchors[1].certificate)[0]
	if got.minVersion[0] != 150 || got.maxVersionExclusive[0] != 156 || got.sctNotAfter != 100 {
		t.Fatalf("anchor constraints still alias the constructor input: %+v", got)
	}
	if store.getAnchorData(anchors[3].certificate) != nil {
		t.Fatal("unexpected entry for an anchor without metadata")
	}
	for _, miss := range [][]byte{nil, {0xff}, roots[0][:len(roots[0])-1], append(bytes.Clone(roots[0]), 0)} {
		if store.getAnchorData(&pki.ParsedCertificate{Cert: miss}) != nil {
			t.Fatal("matched a different DER value")
		}
	}
}

func TestCompiledRootConstraints(t *testing.T) {
	v, err := createBuiltinWithChromeRootStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	chrome := v.systemTrustStore.chrome
	if len(chrome.anchorExtraData) != len(chromeRootCertList) {
		t.Fatal("missing compiled root entries")
	}
	for i, entry := range chrome.anchorExtraData {
		if i > 0 && bytes.Compare(chrome.anchorExtraData[i-1].der, entry.der) >= 0 {
			t.Fatalf("root metadata out of order at entry %d", i)
		}
	}
	var constrained int
	trust := newCertVerifyProcTrustStore(v.systemTrustStore, &v.additionalTrustStore)
	delegate := pathBuilderDelegateImpl{trustStore: trust}
	for _, info := range chromeRootCertList {
		// Look up a separate copy of the DER, as on a path supplied by a peer.
		cert := parseCertificateFromBuffer(bytes.Clone(info.rootCertDER), nil)
		path := &pki.CertPathBuilderResultPath{Certs: pki.ParsedCertificateList{cert}}
		i, ok := chrome.findAnchorData(cert.Cert)
		if !ok || &chrome.anchorExtraData[i].der[0] != &info.rootCertDER[0] {
			t.Fatalf("root %d did not retain its static DER", info.crsRootID)
		}
		extra := chrome.getAnchorData(cert)
		if extra == nil || extra.crsRootID == 0 || extra.crsRootID != info.crsRootID || trust.getCRSRootIDForCert(path) != info.crsRootID {
			t.Fatal("missing root metadata")
		}
		delegate.checkChromeRootConstraints(path)
		if path.Errors.ContainsHighSeverityErrors() {
			t.Fatalf("rejected compiled version constraints on %d", info.crsRootID)
		}
		constraints := trust.getChromeRootConstraints(path)
		if len(constraints) != 0 {
			constrained++
			if len(constraints) != 2 || constraints[0].sctNotAfter == 0 || constraints[0].minVersion == nil ||
				constraints[1].maxVersionExclusive == nil ||
				!delegate.checkPathSatisfiesChromeRootConstraint(path, constraints[0]) ||
				delegate.checkPathSatisfiesChromeRootConstraint(path, constraints[1]) {
				t.Fatalf("lost constraints on root %d", info.crsRootID)
			}
		}
	}
	if chrome.version != 39 || constrained != 47 {
		t.Fatalf("version=%d constrained roots=%d", chrome.version, constrained)
	}
}

func TestChromeRootConstraintBoundaries(t *testing.T) {
	d := pathBuilderDelegateImpl{}
	path := new(pki.CertPathBuilderResultPath)
	ver := version_info.GetVersion()
	for _, tc := range []struct {
		min, max base.Version
		want     bool
	}{
		{ver, nil, true},
		{nil, ver, false},
		{base.NewVersion("155"), nil, false},
		{nil, base.NewVersion("155"), true},
	} {
		constraint := chromeRootCertConstraints{minVersion: tc.min, maxVersionExclusive: tc.max}
		if got := d.checkPathSatisfiesChromeRootConstraint(path, constraint); got != tc.want {
			t.Fatalf("min=%v max=%v: got %v", tc.min, tc.max, got)
		}
	}
}

func TestCompiledTrustAnchorIDsAreCopies(t *testing.T) {
	ids := GetTrustAnchorIDsFromCompiledInRootStore()
	if len(ids) != 28 || len(ids[0]) == 0 {
		t.Fatal("missing compiled trust anchor IDs")
	}
	first := bytes.Clone(ids[0])
	ids[0][0] ^= 1
	if !bytes.Equal(GetTrustAnchorIDsFromCompiledInRootStore()[0], first) {
		t.Fatal("caller modified an embedded trust anchor ID")
	}
}

func TestEVRootCAMetadata(t *testing.T) {
	ev := getEVRootCAMetadata()
	if len(ev.evPolicy) != 58 || len(ev.policyOIDs) != 3 {
		t.Fatal("wrong compiled EV metadata")
	}
	const cabForumEV = "\x67\x81\x0c\x01\x01"
	if oidStringToDER("2.23.140.1.1") != cabForumEV || !ev.isEVPolicyOID(cabForumEV) {
		t.Fatal("missing CA/Browser Forum EV policy")
	}
	two := 0
	for fingerprint, oids := range ev.evPolicy {
		if !ev.hasEVPolicyOID(fingerprint, cabForumEV) {
			t.Fatal("missing policy on an EV root")
		}
		if len(oids) == 2 {
			two++
		}
	}
	if two != 2 {
		t.Fatal("lost a second EV policy")
	}

	// A bad OID in one entry does not remove its other policies or
	// invalidate the corresponding trust anchor for DV verification.
	root := compiledRoots(t)[0]
	var custom evRootCAMetadata
	custom.init([]evMetadataEntry{{fingerprint: sha256.Sum256(root), policyOIDs: [maxOIDsPerCA]string{"bad", "2.23.140.1.1"}}})
	if !custom.hasEVPolicyOID(sha256.Sum256(root), cabForumEV) ||
		custom.isEVPolicyOID("") || custom.hasEVPolicyOID([32]byte{}, cabForumEV) {
		t.Fatal("failed to isolate bad EV metadata")
	}
}

func TestVerificationTrustStore(t *testing.T) {
	v, err := createBuiltinWithChromeRootStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	chrome := v.systemTrustStore.chrome
	defaults := newCertVerifyProcTrustStore(v.systemTrustStore, &v.additionalTrustStore)
	roots := compiledRoots(t)
	explicit, err := createBuiltinWithChromeRootStore(roots[0])
	if err != nil {
		t.Fatal(err)
	}
	local := newCertVerifyProcTrustStore(explicit.systemTrustStore, &explicit.additionalTrustStore)
	for i, raw := range roots {
		c := parseCertificateFromBuffer(raw, nil)
		if c == nil || !defaults.isKnownRoot(c) || !local.isKnownRoot(c) || defaults.isNonChromeRootStoreTrustAnchor(c) {
			t.Fatalf("wrong root classification at %d", i)
		}
		if defaults.trustStore().GetTrust(c) != chrome.GetTrust(c) {
			t.Fatalf("Chrome root constraints lost at %d", i)
		}
		if local.isNonChromeRootStoreTrustAnchor(c) != (i == 0) || local.trustStore().GetTrust(c).IsTrustAnchor() != (i == 0) {
			t.Fatalf("wrong explicit root membership at %d", i)
		}
		var got, want pki.ParsedCertificateList
		defaults.trustStore().SyncGetIssuersOf(c, &got)
		chrome.anchors.SyncGetIssuersOf(c, &want)
		if len(got) != len(want) {
			t.Fatalf("issuer count at %d", i)
		}
		for j := range got {
			if got[j] != want[j] {
				t.Fatalf("issuer order at %d:%d", i, j)
			}
		}
	}
	// The per-verification collection must retain an explicit distrust
	// decision even when the later Chrome store contains the same root.
	c := parseCertificateFromBuffer(roots[0], nil)
	var additional pki.TrustStoreInMemory
	additional.AddDistrustedCertificateBySPKI(string(c.TBS.SPKITLV))
	combined := newCertVerifyProcTrustStore(v.systemTrustStore, &additional)
	if !combined.trustStore().GetTrust(c).IsDistrusted() || !defaults.trustStore().GetTrust(c).IsTrustAnchor() {
		t.Fatal("distrust decision was lost or escaped its verification")
	}
	_, privateRaw := testCertificate(t, "proxy")
	private := parseCertificateFromBuffer(privateRaw, nil)
	additional.AddTrustAnchor(private)
	if !combined.isNonChromeRootStoreTrustAnchor(private) || combined.isKnownRoot(private) || !combined.trustStore().GetTrust(private).IsTrustAnchor() ||
		defaults.trustStore().GetTrust(private).IsTrustAnchor() {
		t.Fatal("additional trust anchor classification or isolation")
	}
}
