// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/encrypted_client_hello.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/mem"
)

func isHexComponent(in []byte) bool {
	if len(in) < 2 || in[0] != '0' || (in[1] != 'x' && in[1] != 'X') {
		return false
	}
	for _, b := range in[2:] {
		if !mem.IsXDigit(b) {
			return false
		}
	}
	return true
}

func isDecimalComponent(in []byte) bool {
	if len(in) == 0 {
		return false
	}
	for _, b := range in {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}

func isValidECHPublicName(name []byte) bool {
	if len(name) == 0 {
		return false
	}
	var last []byte
	for len(name) > 0 {
		dot := bytes.IndexByte(name, '.')
		var component []byte
		if dot < 0 {
			component = name
			last = component
			name = nil
		} else {
			component = name[:dot]
			name = name[dot+1:]
			if len(name) == 0 {
				return false
			}
		}
		if len(component) == 0 || len(component) > 63 || component[0] == '-' || component[len(component)-1] == '-' {
			return false
		}
		for _, b := range component {
			if !mem.IsAlnum(b) && b != '-' {
				return false
			}
		}
	}
	return !isHexComponent(last) && !isDecimalComponent(last)
}

// publicKey, publicName and cipherSuites point into raw.
type echConfig struct {
	raw                                 []byte
	publicKey, publicName, cipherSuites []byte
	kemID                               uint16
	maximumNameLength, configID         uint8
}

func parseECHConfig(in *bs.CBS, out *echConfig, supported *bool, allExtensionsMandatory bool) error {
	var version uint16
	orig := *in
	var contents bs.CBS
	if !in.GetU16(&version) || !in.GetU16LengthPrefixed(&contents) {
		return SSL_R_DECODE_ERROR
	}
	if version != extECH {
		*supported = false
		return nil
	}
	out.raw = bytes.Clone(orig.Data()[:orig.Len()-in.Len()])
	var config, name, key, suites, exts bs.CBS
	config.Init(out.raw)
	if !config.Skip(2) || !config.GetU16LengthPrefixed(&contents) ||
		!contents.GetU8(&out.configID) || !contents.GetU16(&out.kemID) ||
		!contents.GetU16LengthPrefixed(&key) || key.Len() == 0 ||
		!contents.GetU16LengthPrefixed(&suites) || suites.Len() == 0 || suites.Len()%4 != 0 ||
		!contents.GetU8(&out.maximumNameLength) || !contents.GetU8LengthPrefixed(&name) || name.Len() == 0 ||
		!contents.GetU16LengthPrefixed(&exts) || contents.Len() != 0 {
		return SSL_R_DECODE_ERROR
	}
	if !isValidECHPublicName(name.Data()) {
		*supported = false
		return nil
	}
	out.publicKey = key.Data()
	out.publicName = name.Data()
	out.cipherSuites = suites.Data()
	hasUnknownMandatoryExtension := false
	for exts.Len() > 0 {
		var typ uint16
		var data bs.CBS
		if !exts.GetU16(&typ) || !exts.GetU16LengthPrefixed(&data) {
			return SSL_R_DECODE_ERROR
		}
		if typ&0x8000 != 0 || allExtensionsMandatory {
			hasUnknownMandatoryExtension = true
		}
	}
	*supported = !hasUnknownMandatoryExtension
	return nil
}

func isValidECHConfigList(in bs.CBS) (bool, error) {
	var list bs.CBS
	if !in.GetU16LengthPrefixed(&list) || list.Len() == 0 || in.Len() != 0 {
		return false, nil
	}
	for list.Len() > 0 {
		var config echConfig
		var supported bool
		if err := parseECHConfig(&list, &config, &supported, false); err != nil {
			return false, err
		}
	}
	return true, nil
}
