// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/cert_errors.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"strconv"
	"strings"
)

type Severity int

const (
	SeverityHigh Severity = iota
	SeverityWarning
)

type CertErrorID string

func CertErrorIDToDebugString(id CertErrorID) string { return string(id) }

type CertError struct {
	Severity Severity
	ID       CertErrorID
	Params   CertErrorParams
}

func appendLinesWithIndentation(text, indent string, out *strings.Builder) {
	for text != "" {
		var line string
		line, text, _ = strings.Cut(text, "\n")
		out.WriteString(indent)
		out.WriteString(line)
		out.WriteByte('\n')
	}
}

func (e CertError) ToDebugString() string {
	var s strings.Builder
	switch e.Severity {
	case SeverityWarning:
		s.WriteString("WARNING: ")
	case SeverityHigh:
		s.WriteString("ERROR: ")
	}
	s.WriteString(CertErrorIDToDebugString(e.ID))
	s.WriteByte('\n')
	if e.Params != nil {
		appendLinesWithIndentation(e.Params.ToDebugString(), "  ", &s)
	}
	return s.String()
}

type CertErrors struct{ nodes []CertError }

func (e *CertErrors) Add(severity Severity, id CertErrorID, params CertErrorParams) {
	e.nodes = append(e.nodes, CertError{severity, id, params})
}

func (e *CertErrors) AddError(id CertErrorID, params ...CertErrorParams) {
	if len(params) == 0 {
		e.Add(SeverityHigh, id, nil)
	} else {
		e.Add(SeverityHigh, id, params[0])
	}
}

func (e *CertErrors) AddWarning(id CertErrorID, params ...CertErrorParams) {
	if len(params) == 0 {
		e.Add(SeverityWarning, id, nil)
	} else {
		e.Add(SeverityWarning, id, params[0])
	}
}

func (e *CertErrors) ToDebugString() string {
	var s strings.Builder
	for _, node := range e.nodes {
		s.WriteString(node.ToDebugString())
	}
	return s.String()
}

func (e *CertErrors) ContainsErrorWithSeverity(id CertErrorID, severity Severity) bool {
	for _, node := range e.nodes {
		if node.ID == id && node.Severity == severity {
			return true
		}
	}
	return false
}

func (e *CertErrors) ContainsError(id CertErrorID) bool {
	return e.ContainsErrorWithSeverity(id, SeverityHigh)
}

func (e *CertErrors) ContainsAnyErrorWithSeverity(severity Severity) bool {
	for _, node := range e.nodes {
		if node.Severity == severity {
			return true
		}
	}
	return false
}

type CertPathErrors struct {
	certErrors  []CertErrors // Growing this vector may invalidate previously returned pointers.
	otherErrors CertErrors
}

func (e *CertPathErrors) GetErrorsForCert(index int) *CertErrors {
	if index >= len(e.certErrors) {
		e.certErrors = append(e.certErrors, make([]CertErrors, index+1-len(e.certErrors))...)
	}
	return &e.certErrors[index]
}

// LookupErrorsForCert is the const overload of GetErrorsForCert.
func (e *CertPathErrors) LookupErrorsForCert(index int) *CertErrors {
	if index >= len(e.certErrors) {
		return nil
	}
	return &e.certErrors[index]
}

func (e *CertPathErrors) GetOtherErrors() *CertErrors { return &e.otherErrors }

func (e *CertPathErrors) ContainsError(id CertErrorID) bool {
	for i := range e.certErrors {
		if e.certErrors[i].ContainsError(id) {
			return true
		}
	}
	return e.otherErrors.ContainsError(id)
}

func (e *CertPathErrors) ContainsAnyErrorWithSeverity(severity Severity) bool {
	for i := range e.certErrors {
		if e.certErrors[i].ContainsAnyErrorWithSeverity(severity) {
			return true
		}
	}
	return e.otherErrors.ContainsAnyErrorWithSeverity(severity)
}

func (e *CertPathErrors) ContainsHighSeverityErrors() bool {
	return e.ContainsAnyErrorWithSeverity(SeverityHigh)
}

func (e *CertPathErrors) FindSingleHighSeverityError(depth *int) (CertErrorID, bool) {
	var seen CertErrorID
	found := false
	for i := -1; i < len(e.certErrors); i++ {
		errors := e.GetOtherErrors()
		if i >= 0 {
			errors = e.LookupErrorsForCert(i)
		}
		for _, node := range errors.nodes {
			if node.Severity == SeverityHigh {
				if !found {
					seen = node.ID
					found = true
					*depth = i
				} else if seen != node.ID {
					return "", false
				}
			}
		}
	}
	return seen, found
}

func (e *CertPathErrors) ToDebugString(certs ParsedCertificateList) string {
	var result strings.Builder
	for i := range e.certErrors {
		s := e.certErrors[i].ToDebugString()
		if s == "" {
			continue
		}
		var name string
		if i < len(certs) && certs[i] != nil {
			var subject RDNSequence
			if ParseName(certs[i].TBS.SubjectTLV, &subject) && ConvertToRFC2253(subject, &name) {
				name = " (" + name + ")"
			}
		}
		result.WriteString("----- Certificate i=" + strconv.Itoa(i) + name + " -----\n")
		result.WriteString(s + "\n")
	}
	if s := e.otherErrors.ToDebugString(); s != "" {
		result.WriteString("----- Other errors (not certificate specific) -----\n")
		result.WriteString(s + "\n")
	}
	return result.String()
}
