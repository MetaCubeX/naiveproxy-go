"""Extract Chromium's pinned certificate entry points for differential tests."""

import re

from tools import ROOT
from tools.upstream import source

from . import boringssl, run


def definition(repo, unit, name):
    src = source(repo, "net/cert/" + unit + ".cc")
    body = re.search(
        r"^[\w:<>]+\s+" + re.escape(name) + r"\([^;{}]*\)(?: const)? \{.*?^\}",
        src,
        re.MULTILINE | re.DOTALL,
    )
    if not body:
        raise ValueError("Missing " + unit + ".cc " + name)
    return body[0]


def build(repo, dest):
    src = dest / "src"
    if not (dest / "libpki.a").exists():
        raise SystemExit("Build libpki before the certificate peer")
    build = dest / "ssl"
    build.mkdir(exist_ok=True)
    code = [
        "// Copyright The Chromium Authors",
        "// Use of this source code is governed by a BSD-style license in LICENSE.",
        "namespace x509_util {",
        definition(repo, "x509_util", "DefaultParseCertificateOptions"),
        definition(repo, "x509_util", "CreateCertBuffersFromPKCS7Bytes"),
        "}",
        definition(repo, "x509_cert_types", "CertPrincipal::ParseDistinguishedName"),
        definition(repo, "x509_cert_types", "CertPrincipal::GetDisplayName"),
        definition(
            repo, "x509_certificate", "X509Certificate::ParsedFields::Initialize"
        ),
        definition(
            repo, "x509_certificate", "CreateCertBufferFromBytesWithSanityCheck"
        ),
        definition(
            repo, "x509_certificate", "X509Certificate::CreateCertBuffersFromBytes"
        ),
        definition(
            repo, "x509_certificate", "X509Certificate::CreateCertificateListFromBytes"
        ),
    ]
    (build / "x509.inc").write_text("\n".join(code) + "\n", encoding="utf-8")
    run(
        *boringssl.flags(src),
        "-I" + str(build),
        ROOT / "internal/net/cert/testdata/tls_x509.cc",
        dest / "libpki.a",
        dest / "libcrypto.a",
        "-pthread",
        "-o",
        build / "x509",
    )
