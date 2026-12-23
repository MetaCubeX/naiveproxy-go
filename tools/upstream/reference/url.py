"""Compile the pinned Chromium URL parser/canonicalizer into a test peer."""

import os
import re

from tools import ROOT
from tools.upstream import URL, extract
from tools.upstream import source as get

from . import compile_many, run


def identity_methods(repo):
    """Compile GetIdentityFromURL with Chromium's conversion and escape code."""
    def section(path, first, last):
        return "\n".join(get(repo, path).splitlines()[first - 1:last])

    # C++20 has the iterator form of assign but no C++23 assign_range.
    utf = section("base/strings/utf_string_conversions.cc", 28, 331).replace(
        "assign_range(src_str)", "assign(src_str.begin(), src_str.end())"
    )
    return "\n".join([
        "namespace base {",
        section("base/strings/utf_string_conversion_utils.h", 26, 34),
        utf,
        section("base/strings/string_util.h", 487, 492),
        section("base/strings/string_util.cc", 350, 357),
        section("base/strings/escape.h", 74, 113),
        (
            "std::string UnescapeBinaryURLComponent(std::string_view, "
            "UnescapeRule::Type = UnescapeRule::NORMAL);"
        ),
        section("base/strings/escape.cc", 186, 203),
        section("base/strings/escape.cc", 613, 632),
        section("base/strings/escape.cc", 538, 611),
        "}",
        section("net/base/url_util.cc", 56, 67),
        section("net/base/url_util.cc", 540, 545),
        "",
    ])


def build(repo, root):
    dest = root / "url-ref"
    dest.mkdir(parents=True, exist_ok=True)
    source = dest / "url"
    extract(repo, URL, source)
    files = [
        f
        for f in source.glob("url_*.cc")
        if not re.search(r"test|idna|_icu\.cc", f.name)
    ]
    files += [source / "third_party/mozilla/url_parse.cc"]
    for path in files + list(source.rglob("*.h")):
        src = re.sub('^#include "base/[^"]+"', "", path.read_text(), flags=re.MULTILINE)
        # span::copy_from() in Chromium extends std::span, and the GCC 10
        # library lacks the two-argument deduction guide for const views.
        src = src.replace(
            "Span().subspan(cur_len_, str_len).copy_from(base::span(str));",
            "std::copy(str.begin(), str.end(), buffer_ + cur_len_);",
        )
        src = re.sub(
            r"UNSAFE_BUFFERS\(base::span\(new_buf, sz\)\)\s*"
            r"\.copy_prefix_from\(\s*CanonOutputT<T>::Span\(\)"
            r"\.first\(std::min\(sz, this->cur_len_\)\)\);",
            "std::copy_n(this->buffer_, std::min(sz,this->cur_len_), new_buf);",
            src,
        )
        path.write_text(src)
    (dest / "icu_utf.h").write_text(get(repo, "base/third_party/icu/icu_utf.h"))
    gurl = get(repo, "url/gurl.cc")
    methods = []
    for method in (
        "GURL::GURL(const GURL& other)",
        "GURL::GURL(GURL&& other)",
        "GURL::GURL(std::string_view url_string)",
        "template <typename T, typename CharT>\nvoid GURL::InitCanonical(",
        "GURL GURL::Resolve(std::string_view relative)",
        "GURL GURL::ReplaceComponents(const Replacements& replacements)",
        "void GURL::ProcessFileSystemURLAfterReplaceComponents()",
        "GURL GURL::GetAsReferrer() const",
        "GURL GURL::GetWithEmptyPath() const",
        "bool GURL::IsStandard() const",
        "bool GURL::SchemeIs(std::string_view lower_ascii_scheme)",
        "int GURL::IntPort() const",
        "int GURL::EffectiveIntPort() const",
        "std::string GURL::ExtractFileName() const",
        "std::string_view GURL::PathForRequestPiece() const",
        "std::string_view GURL::HostNoBracketsPiece() const",
    ):
        start = gurl.index(method)
        methods.append(gurl[start : gurl.index("\n}", start) + 2])
    (dest / "methods_gurl.h").write_text("\n\n".join(methods) + "\n")
    # Exercise Chromium's origin policy on ALPS and ORIGIN inputs. Skip
    # GetURL and memory accounting, which require the full browser runtime.
    origin = get(repo, "url/scheme_host_port.cc")
    first = origin.index("namespace url {")
    end = origin.index("GURL SchemeHostPort::GetURL()")
    serialize = origin.index("std::string SchemeHostPort::SerializeInternal(")
    origin = origin[first:end] + origin[serialize:]
    (dest / "methods_scheme_host_port.h").write_text(
        origin.replace("std::ranges::contains", "Contains").replace(
            "base::NumberToString", "std::to_string"
        )
    )
    (dest / "methods_identity.h").write_text(identity_methods(repo))
    testdata = ROOT / "internal/net/base/testdata"
    flags = [
        os.environ.get("CXX", "c++"),
        "-std=c++20",
        "-O2",
        "-ffunction-sections",
        "-fdata-sections",
        "-I" + str(dest),
        "-include",
        testdata / "base.h",
    ]

    def obj(path):
        output = dest / (path.name + ".o")
        run(*flags, "-c", path, "-o", output)
        return output

    objects = compile_many(obj, files)
    run(
        *flags,
        testdata / "reference.cc",
        *objects,
        "-Wl,--gc-sections",
        "-o",
        dest / "reference",
    )
