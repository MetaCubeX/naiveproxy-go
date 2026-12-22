"""Check source and Go symbols against the pinned NaiveProxy tree."""

import csv
import re
from functools import lru_cache
from pathlib import Path

from tools import ROOT

from . import BORINGSSL, QUICHE, REV, git

port = ROOT / "internal/boringssl"
cpp = re.compile(
    r"^(?:static )?(?:int|void|bool|char|uint8_t|size_t|CBS_ASN1_TAG|struct \w+) \*?(?:bssl::)?(\w+)\(",
    re.MULTILINE,
)
go = re.compile(
    r"^func (?:\((?:\w+ )?\*?(\w+)(?:\[[^\]\n]+\])?\) )?(\w+)(?:\[.*?\])?\(",
    re.MULTILINE,
)
exceptions = {
    "CBBFinishArray": "CBB_FinishArray",
    "CBB_get_utf8_len": "GetUTF8Len",
    "CBS_parse_rfc5280_time_internal": "cbs_parse_rfc5280_time_internal",
    "cbb_buffer_reserve": "cbbBuffer_reserve",
    "cbb_buffer_add": "cbbBuffer_add",
    "add_base128_integer": "cbb_add_base128_integer",
    "parse_asn1_tag": "cbs_parse_asn1_tag",
    "CBBAsSpan": "CBB_AsSpan",
}


def normalize(key):
    key = exceptions.get(key, key)
    if key.startswith("OPENSSL_"):
        key = key[8:].capitalize()
    return (key[0].isupper(), key.replace("_", "").lower())


def check_bytestring(unit, names, target):
    methods = {}
    for receiver, name in go.findall((port / target).read_text(encoding="utf-8")):
        prefix = receiver if name[0].isupper() else receiver.lower()
        if receiver == "cbbBuffer":
            prefix = receiver
        key = prefix + "_" + name if prefix else name
        methods[normalize(key)] = (receiver + "." if receiver else "") + name
    for name in names:
        method = methods.pop(normalize(name), None)
        if not method:
            raise SystemExit(f"{unit}: missing {name} in {target}")
    return len(names)


# The C++ overloads, operators and default constructor do not have Go names.
pki = re.compile(
    r"^(?:(?:bool|size_t|Span<const uint8_t>|std::optional<BitString>) )?((?:\w+::)?(?:operator[!=<>]+|\w+))\(([^)]*)\)",
    re.MULTILINE,
)
renamed = {
    "ByteReader::ByteReader": "NewByteReader",
    "ByteReader::ReadByte": "ByteReader.ReadOctet",
    "ByteReader::Advance": "ByteReader.advance",
    "BitString::BitString": "NewBitString",
    "Parser::Parser": "NewParser",
    "ParseBoolInternal": "parseBoolInternal",
    "DecimalStringToUint": "decimalStringToUint",
    "ValidateGeneralizedTime": "validateGeneralizedTime",
    "GetUnsignedIntegerLength": "getUnsignedIntegerLength",
    "operator==": "Input.Equal",
    "operator!=": "Input.NotEqual",
    "operator>": "GeneralizedTime.Greater",
    "operator<=": "GeneralizedTime.LessEqual",
    "operator>=": "GeneralizedTime.GreaterEqual",
}

quiche_units = [
    "http2/hpack/hpack_" + name
    for name in ("constants", "entry", "header_table", "static_table")
]
quiche_units.append("quic/core/qpack/qpack_static_table")
quiche_cpp = re.compile(
    r"^(?:const )?(?:[\w:<>]+&? )?((?:\w+::)?\w+)\(([^)]*)\)", re.MULTILINE
)
quiche_renamed = {
    "HpackHeaderTable::HpackHeaderTable": "NewHpackHeaderTable",
    "HpackStaticTable::HpackStaticTable": "zero value of HpackStaticTable",
    "HpackEntry::HpackEntry": "NewHpackEntry",
    "HpackHeaderTable::EvictionCountForEntry": "HpackHeaderTable.evictionCountForEntry",
    "HpackHeaderTable::EvictionCountToReclaim": "HpackHeaderTable.evictionCountToReclaim",
    "HpackHeaderTable::Evict": "HpackHeaderTable.evict",
}


def go_symbols(path):
    for receiver, name in go.findall(path.read_text(encoding="utf-8")):
        yield f"{receiver}.{name}" if receiver else name


def check_mappings(repo):
    """Larger translation units use an explicit client-side subset."""

    @lru_cache(None)
    def upstream(path):
        code = git(repo, "show", f"{REV}:{path}").decode()
        # Consume literals before stripping comments. An Accept header such
        # as "*/*" otherwise hides everything up to the next block comment.
        return re.sub(
            r'''"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])'|//[^\n]*|/\*.*?\*/''',
            " ",
            code,
            flags=re.DOTALL,
        )

    @lru_cache(None)
    def methods(path):
        return set(go_symbols(ROOT / path))

    with (
        Path(__file__)
        .with_name("mappings.tsv")
        .open(encoding="utf-8", newline="") as table
    ):
        entries = csv.DictReader(table, delimiter="\t")
        seen = set()
        for row in entries:
            unit, symbol = row["source_file"], row["source_symbol"]
            target, method = row["go_file"], row["go_symbol"]
            key = unit, symbol, target, method
            if key in seen:
                raise SystemExit(f"mappings.tsv:{entries.line_num}: duplicate entry")
            seen.add(key)
            # clang-format may wrap nested class names after a scope operator.
            name = r"::\s*".join(map(re.escape, symbol.split("::")))
            pattern = (
                r"^[ \t]*(?:\[\[nodiscard\]\] )?(?:[\w:<>,*& ]+[\s*&])?"
                + name
                + r"\s*\("
            )
            definition = (
                r"^(?:[a-zA-Z_][^;\n{}]*[\s*&])?"
                + name
                + r"\([^;{}]*?\)[^;{}]*\{"
            )
            # Function-like macros can be the source of a Go function.
            macro = r"^[ \t]*#[ \t]*define[ \t]+" + name + r"\("
            # BoringSSL defines the EVP digest accessors with this macro.
            method_function = (
                r"^DEFINE_METHOD_FUNCTION\(\w+,\s*" + re.escape(symbol) + r"\)\s*\{"
            )
            code = upstream(unit)
            if not any(
                re.search(expr, code, re.MULTILINE)
                for expr in (definition, pattern, macro, method_function)
            ):
                raise SystemExit(f"{unit}: missing source symbol {symbol}")
            if method not in methods(target):
                raise SystemExit(f"{target}: missing Go symbol {method}")
    return len(seen)


def check(repo):
    files = (
        git(repo, "ls-tree", "--name-only", BORINGSSL + ":crypto/bytestring")
        .decode()
        .splitlines()
    )
    units = ["crypto/bytestring/" + f for f in files if f.endswith(".cc")]
    units += ["crypto/asn1/posix_time.cc"]
    count = 0
    for unit in units:
        code = git(repo, "show", BORINGSSL + ":" + unit).decode()
        names = cpp.findall(code)
        if not names:
            raise SystemExit("no definitions in " + unit)
        count += check_bytestring(unit, names, unit[:-3] + ".go")
    count += check_bytestring(
        "crypto/bytestring/internal.h",
        ["CBBAsSpan", "D2IFromCBS", "I2DFromCBB"],
        "crypto/bytestring/internal.go",
    )
    count += check_bytestring(
        "include/openssl/bytestring.h",
        ["CBS_init", "CBS_data", "CBS_len"],
        "crypto/bytestring/cbs.go",
    )

    for name in ("input", "parse_values", "parser"):
        unit = f"pki/{name}.cc"
        target = f"pki/der/{name}.go"
        code = git(repo, "show", BORINGSSL + ":" + unit).decode()
        definitions = pki.findall(code)
        methods = set(go_symbols(port / target))
        for cppname, params in definitions:
            method = renamed.get(cppname, cppname.replace("::", "."))
            if cppname == "operator<":
                method = "Input.Less" if name == "input" else "GeneralizedTime.Less"
            if cppname == "Parser::ReadOptionalTag" and "std::optional" in params:
                method = "Parser.ReadOptionalTagValue"
            if cppname == "Parser::Parser" and not params:
                method = "zero value of Parser"
            elif method not in methods:
                raise SystemExit(f"{unit}: missing {cppname} in {target}")
            else:
                methods.remove(method)
        count += len(definitions)

    q_count = 0
    for unit in quiche_units:
        target = ROOT / "internal/quiche" / (unit + ".go")
        definitions = quiche_cpp.findall(
            git(repo, "show", QUICHE + ":quiche/" + unit + ".cc").decode()
        )
        methods = set(go_symbols(target))
        for cppname, params in definitions:
            method = quiche_renamed.get(cppname, cppname.replace("::", "."))
            if cppname == "HpackEntry::Size" and params:
                method = "EntrySize"
            if method != "zero value of HpackStaticTable":
                if method not in methods:
                    raise SystemExit(f"{unit}: missing {cppname} in {target}")
                methods.remove(method)
        q_count += len(definitions)
    mapped = check_mappings(repo)
    print(
        f"Checked {count + q_count} automatically matched and {mapped} explicitly mapped symbols"
    )
