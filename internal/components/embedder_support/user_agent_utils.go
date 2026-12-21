// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of components/embedder_support/user_agent_utils.cc in NaiveProxy v154.0.8037.49-5.

// Package embedder_support builds user agent and client hint values for preamble
// requests.
package embedder_support

import (
	"strconv"
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/base/version_info"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
)

type userAgentBrandVersionType uint8

const (
	majorVersion userAgentBrandVersionType = iota
	fullVersion
)

const (
	desktopFormFactor = "Desktop"
	mobileFormFactor  = "Mobile"
)

type userAgentBrandVersion struct {
	brand   string
	version string
}

type UserAgentMetadata struct {
	brandVersionList     []userAgentBrandVersion
	brandFullVersionList []userAgentBrandVersion
	fullVersion          string
	Platform             string
	platformVersion      string
	architecture         string
	model                string
	Mobile               bool
	bitness              string
	wow64                bool
	formFactors          []string
}

func serializeBrandVersionList(uaBrandVersionList []userAgentBrandVersion) string {
	var brandVersionHeader http.List
	for _, brandVersion := range uaBrandVersionList {
		if brandVersion.version == "" {
			brandVersionHeader = append(brandVersionHeader, http.NewItemMember(brandVersion.brand, nil))
		} else {
			brandVersionHeader = append(brandVersionHeader, http.NewItemMember(brandVersion.brand,
				http.Parameters{{Name: "v", Value: brandVersion.version}}))
		}
	}
	value, _ := http.SerializeList(brandVersionHeader)
	return value
}

func (m UserAgentMetadata) SerializeBrandFullVersionList() string {
	return serializeBrandVersionList(m.brandFullVersionList)
}

func (m UserAgentMetadata) SerializeBrandMajorVersionList() string {
	return serializeBrandVersionList(m.brandVersionList)
}

func getUserAgentBrandList(major, full string, outputVersionType userAgentBrandVersionType, additionalBrandVersion *userAgentBrandVersion) []userAgentBrandVersion {
	majorVersionNumber, ok := base.StringToInt(major)
	base.Check(ok, "invalid major version")
	brand := version_info.GetProductName()
	brandVersion := major
	if outputVersionType == fullVersion {
		brandVersion = full
	}
	return generateBrandVersionList(majorVersionNumber, &brand, brandVersion, outputVersionType, additionalBrandVersion)
}

func getUserAgentBrandMajorVersionListInternal(additionalBrandVersion *userAgentBrandVersion) []userAgentBrandVersion {
	return getUserAgentBrandList(version_info.GetMajorVersionNumber(), version_info.GetVersionNumber(),
		majorVersion, additionalBrandVersion)
}

func getUserAgentBrandFullVersionListInternal(additionalBrandVersion *userAgentBrandVersion) []userAgentBrandVersion {
	return getUserAgentBrandList(version_info.GetMajorVersionNumber(), version_info.GetVersionNumber(),
		fullVersion, additionalBrandVersion)
}

// No headless, mobile or User-Agent command line switches in this client.
func getUserAgentInternal() string {
	product := getProductAndVersion()
	return buildUnifiedPlatformUserAgentFromProduct(product)
}

func getRandomOrder(seed, size int) []int {
	base.Check(size >= 2, "invalid brand list size")
	base.Check(size <= 4, "invalid brand list size")
	if size == 2 {
		return []int{seed % size, (seed + 1) % size}
	}
	if size == 3 {
		orders := [...][3]int{
			{0, 1, 2}, {0, 2, 1}, {1, 0, 2},
			{1, 2, 0}, {2, 0, 1}, {2, 1, 0},
		}
		order := orders[seed%len(orders)]
		return order[:]
	}
	orders := [...][4]int{
		{0, 1, 2, 3}, {0, 1, 3, 2}, {0, 2, 1, 3}, {0, 2, 3, 1}, {0, 3, 1, 2}, {0, 3, 2, 1},
		{1, 0, 2, 3}, {1, 0, 3, 2}, {1, 2, 0, 3}, {1, 2, 3, 0}, {1, 3, 0, 2}, {1, 3, 2, 0},
		{2, 0, 1, 3}, {2, 0, 3, 1}, {2, 1, 0, 3}, {2, 1, 3, 0}, {2, 3, 0, 1}, {2, 3, 1, 0},
		{3, 0, 1, 2}, {3, 0, 2, 1}, {3, 1, 0, 2}, {3, 1, 2, 0}, {3, 2, 0, 1}, {3, 2, 1, 0},
	}
	order := orders[seed%len(orders)]
	return order[:]
}

func shuffleBrandList(brandVersionList []userAgentBrandVersion, seed int) []userAgentBrandVersion {
	order := getRandomOrder(seed, len(brandVersionList))
	base.Check(len(brandVersionList) == len(order), "invalid brand order")
	shuffledBrandVersionList := make([]userAgentBrandVersion, len(brandVersionList))
	for i := 0; i < len(order); i++ {
		shuffledBrandVersionList[order[i]] = brandVersionList[i]
	}
	return shuffledBrandVersionList
}

// BUILDFLAG(IS_LINUX) in the official reference build, on every Go host.
func getUnifiedPlatform() string { return "X11; Linux x86_64" }

func buildCpuInfo() string {
	machine := unameMachine()
	if machine == "x86_64" && strconv.IntSize == 32 {
		return "i686 (x86_64)"
	}
	return machine
}

func getPosixCpuArchitecture() string {
	cpuInfo := buildCpuInfo()
	if strings.HasPrefix(cpuInfo, "arm") || strings.HasPrefix(cpuInfo, "aarch") {
		return "arm"
	}
	if (strings.HasPrefix(cpuInfo, "i") && len(cpuInfo) >= 4 && cpuInfo[2:4] == "86") ||
		strings.HasPrefix(cpuInfo, "x86") {
		return "x86"
	}
	return ""
}

func getProductAndVersion() string {
	return version_info.GetProductNameAndVersionForReducedUserAgent()
}

func GetUserAgent() string {
	return getUserAgentInternal()
}

func generateBrandVersionList(seed int, brand *string, version string, outputVersionType userAgentBrandVersionType, additionalBrandVersion *userAgentBrandVersion) []userAgentBrandVersion {
	base.Check(seed >= 0, "invalid brand seed")
	greaseyBV := getGreasedUserAgentBrandVersion(seed, outputVersionType)
	chromiumBV := userAgentBrandVersion{"Chromium", version}
	brandVersionList := []userAgentBrandVersion{greaseyBV, chromiumBV}
	if brand != nil {
		brandVersionList = append(brandVersionList, userAgentBrandVersion{*brand, version})
	}
	if additionalBrandVersion != nil {
		brandVersionList = append(brandVersionList, *additionalBrandVersion)
	}
	return shuffleBrandList(brandVersionList, seed)
}

func getProcessedGreasedBrandVersion(greaseyBrand, greaseyVersion string, outputVersionType userAgentBrandVersionType) userAgentBrandVersion {
	var greaseyMajorVersion, greaseyFullVersion string
	version := base.NewVersion(greaseyVersion)
	base.Check(version.IsValid(), "invalid greased version")
	if len(version) > 1 {
		greaseyMajorVersion = base.NumberToString(version[0])
		greaseyFullVersion = greaseyVersion
	} else {
		greaseyMajorVersion = greaseyVersion
		greaseyFullVersion = base.StrCat([]string{greaseyVersion, ".0.0.0"})
	}
	outputGreaseyBV := userAgentBrandVersion{greaseyBrand, greaseyMajorVersion}
	if outputVersionType == fullVersion {
		outputGreaseyBV.version = greaseyFullVersion
	}
	return outputGreaseyBV
}

func getGreasedUserAgentBrandVersion(seed int, outputVersionType userAgentBrandVersionType) userAgentBrandVersion {
	greaseyChars := [...]string{" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"}
	greasedVersions := [...]string{"8", "99", "24"}
	greaseyBrand := base.StrCat([]string{"Not", greaseyChars[seed%len(greaseyChars)], "A",
		greaseyChars[(seed+1)%len(greaseyChars)], "Brand"})
	greaseyVersion := greasedVersions[seed%len(greasedVersions)]
	return getProcessedGreasedBrandVersion(greaseyBrand, greaseyVersion, outputVersionType)
}

func getMobileBitForUAMetadata() bool { return false }

func getPlatformVersion() string { return "" }

func getPlatformForUAMetadata() string { return version_info.GetOSType() }

func GetUserAgentMetadata(onlyLowEntropyCH bool) UserAgentMetadata {
	var metadata UserAgentMetadata
	metadata.brandVersionList = getUserAgentBrandMajorVersionListInternal(nil)
	metadata.Mobile = getMobileBitForUAMetadata()
	metadata.Platform = getPlatformForUAMetadata()

	if onlyLowEntropyCH {
		return metadata
	}

	metadata.brandFullVersionList = getUserAgentBrandFullVersionListInternal(nil)
	metadata.fullVersion = version_info.GetVersionNumber()
	metadata.architecture = getCpuArchitecture()
	metadata.model = buildModelInfo()
	metadata.formFactors = getFormFactorsClientHint(metadata, metadata.Mobile)
	metadata.bitness = getCpuBitness()
	metadata.wow64 = isWoW64()
	metadata.platformVersion = getPlatformVersion()
	return metadata
}

func getFormFactorsClientHint(_ UserAgentMetadata, isMobile bool) []string {
	if isMobile {
		return []string{mobileFormFactor}
	}
	return []string{desktopFormFactor}
}

func getCpuArchitecture() string { return getPosixCpuArchitecture() }

func getCpuBitness() string {
	if strings.Contains(buildCpuInfo(), "64") {
		return "64"
	}
	return "32"
}

func buildUnifiedPlatformUserAgentFromProduct(product string) string {
	return buildUserAgentFromOSAndProduct(getUnifiedPlatform(), product)
}

func buildModelInfo() string { return "" }

func buildUserAgentFromOSAndProduct(osInfo, product string) string {
	userAgent := "Mozilla/5.0 (" + osInfo + ") AppleWebKit/537.36 (KHTML, like Gecko) " +
		product + " Safari/537.36"
	return userAgent
}

func isWoW64() bool { return false }
