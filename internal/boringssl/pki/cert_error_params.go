// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/cert_error_params.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"strconv"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

type CertErrorParams interface{ ToDebugString() string }
type certErrorParams2Der struct {
	name1, der1 string
	name2       *string
	der2        string
}

func (p certErrorParams2Der) ToDebugString() string {
	result := appendDer(p.name1, p.der1)
	if p.name2 != nil {
		result += "\n" + appendDer(*p.name2, p.der2)
	}
	return result
}

func appendDer(name, data string) string { return name + ": " + HexEncode([]byte(data)) }

type certErrorParams1SizeT struct {
	name  string
	value uint64
}

func (p certErrorParams1SizeT) ToDebugString() string {
	return p.name + ": " + strconv.FormatUint(p.value, 10)
}

type certErrorParams2SizeT struct {
	name1  string
	value1 uint64
	name2  string
	value2 uint64
}

func (p certErrorParams2SizeT) ToDebugString() string {
	return p.name1 + ": " + strconv.FormatUint(p.value1, 10) + "\n" +
		p.name2 + ": " + strconv.FormatUint(p.value2, 10)
}

func CreateCertErrorParams1Der(name string, data der.Input) CertErrorParams {
	return certErrorParams2Der{name, string(data), nil, ""}
}

func CreateCertErrorParams2Der(name1 string, data1 der.Input, name2 string, data2 der.Input) CertErrorParams {
	return certErrorParams2Der{name1, string(data1), &name2, string(data2)}
}

func CreateCertErrorParams1SizeT(name string, value uint64) CertErrorParams {
	return certErrorParams1SizeT{name, value}
}

func CreateCertErrorParams2SizeT(name1 string, v1 uint64, name2 string, v2 uint64) CertErrorParams {
	return certErrorParams2SizeT{name1, v1, name2, v2}
}
