package embedder_support

import (
	"strconv"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/testutil/peer"
)

func TestUserAgent(t *testing.T) {
	if s := GetUserAgent(); s != "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36" {
		t.Fatal(s)
	}
	m := GetUserAgentMetadata(false)
	if s := m.SerializeBrandMajorVersionList(); s != `"Chromium";v="154", "Google Chrome";v="154", "Not A(Brand";v="99"` || m.Mobile || m.Platform != "Linux" {
		t.Fatal(s, m)
	}
}

func TestSerializeBrandVersionList(t *testing.T) {
	const brand = "A\\B\"C"
	if got := serializeBrandVersionList([]userAgentBrandVersion{{brand, ""}, {"Chromium", "154"}}); got != `"A\\B\"C", "Chromium";v="154"` {
		t.Fatal(got)
	}
	if got := serializeBrandVersionList([]userAgentBrandVersion{{"bad\nname", "1"}}); got != "" {
		t.Fatal(got)
	}
	for seed := 0; seed < 2; seed++ {
		l := generateBrandVersionList(seed, nil, "154", majorVersion, nil)
		if len(l) != 2 || l[(seed+1)%2].brand != "Chromium" {
			t.Fatal(l)
		}
	}
}

func TestReferenceBrandLists(t *testing.T) {
	var inputs []string
	for i := 1; i <= 512; i++ {
		inputs = append(inputs, "U"+strconv.Itoa(i))
	}
	peer.Compare(t, "NAIVE_CLIENT_REFERENCE", inputs, func(s string) []string {
		seed, _ := strconv.Atoi(s[1:])
		brand := "Google Chrome"
		m := UserAgentMetadata{brandVersionList: generateBrandVersionList(seed, &brand, strconv.Itoa(seed), majorVersion, nil)}
		return []string{m.SerializeBrandMajorVersionList()}
	})
}

func TestMetadataEntropy(t *testing.T) {
	low, all := GetUserAgentMetadata(true), GetUserAgentMetadata(false)
	if low.SerializeBrandMajorVersionList() != all.SerializeBrandMajorVersionList() ||
		low.Platform != all.Platform || low.Mobile != all.Mobile {
		t.Fatal("low entropy fields changed", low, all)
	}
	if low.SerializeBrandFullVersionList() != "" || low.fullVersion != "" || low.architecture != "" ||
		low.bitness != "" || len(low.formFactors) != 0 {
		t.Fatal(low)
	}
	if all.fullVersion != "154.0.8037.49" || all.platformVersion != "" || all.model != "" || all.wow64 ||
		len(all.formFactors) != 1 || all.formFactors[0] != "Desktop" ||
		all.SerializeBrandFullVersionList() != `"Chromium";v="154.0.8037.49", "Google Chrome";v="154.0.8037.49", "Not A(Brand";v="99.0.0.0"` {
		t.Fatal(all)
	}
}

func TestAdditionalBrandAndGreasedVersion(t *testing.T) {
	brand := ""
	extra := userAgentBrandVersion{"Test Browser", "80"}
	l := generateBrandVersionList(23, &brand, "154.0.8037.49", fullVersion, &extra)
	if len(l) != 4 || l[0] != extra || l[1].brand != "" || l[2].brand != "Chromium" || l[3].version != "24.0.0.0" {
		t.Fatal(l)
	}
	for kind, want := range map[userAgentBrandVersionType]string{majorVersion: "8", fullVersion: "8.1.2.3"} {
		if got := getProcessedGreasedBrandVersion("test", "8.1.2.3", kind); got.version != want {
			t.Fatal(got)
		}
	}
}
