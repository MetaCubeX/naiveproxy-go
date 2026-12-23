"""Production Go functions and upstream locations for a source review."""

import csv
import hashlib
import os
import re
import subprocess
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from tools import ROOT
from tools.upstream import REV, git

try:
    import tree_sitter_cpp
    import tree_sitter_go
    from tree_sitter import Language, Parser
except ImportError as exc:
    raise SystemExit("Install tools/upstream/requirements.txt to run review") from exc

GO = Parser(Language(tree_sitter_go.language()))
CPP = Parser(Language(tree_sitter_cpp.language()))
TARGETS = (
    "windows/amd64",
    "windows/386",
    "linux/amd64",
    "linux/arm64",
    "android/arm64",
    "darwin/arm64",
    "js/wasm",
    "wasip1/wasm",
    "plan9/amd64",
)


def production_files():
    paths = set()
    for target in TARGETS:
        goos, arch = target.split("/")
        rows = subprocess.check_output(
            [
                "go",
                "list",
                "-deps",
                "-f",
                '{{if and .Module .Module.Main}}{{.Dir}}|{{join .GoFiles " "}}{{end}}',
                ".",
            ],
            cwd=ROOT,
            text=True,
            env=dict(os.environ, GOOS=goos, GOARCH=arch, CGO_ENABLED="0", GOWORK="off"),
        )
        for row in rows.splitlines():
            if row:
                directory, names = row.split("|")
                rel = Path(directory).relative_to(ROOT)
                paths.update((rel / name).as_posix() for name in names.split())
    return sorted(paths)


@dataclass(frozen=True, order=True)
class Location:
    file: str
    symbol: str
    start: int
    end: int


def text(node):
    return node.text.decode("utf-8", "replace")


def code_lines(node):
    """Count active physical lines once, including braces but excluding comments."""
    lines = set()
    stack = [node]
    while stack:
        item = stack.pop()
        if item.type == "comment":
            continue
        if item.child_count:
            stack.extend(item.children)
        elif item.text.strip():
            lines.update(range(item.start_point.row, item.end_point.row + 1))
    return len(lines)


def go_declarations(path, data):
    """Only package constants and variables, never assignments or locals."""
    for node in GO.parse(data).root_node.named_children:
        if node.type not in ("const_declaration", "var_declaration"):
            continue
        for spec in node.named_children:
            items = spec.named_children if spec.type == "var_spec_list" else [spec]
            for item in items:
                for name in item.children_by_field_name("name"):
                    if text(name) != "_":
                        yield Location(
                            path,
                            text(name),
                            item.start_point.row + 1,
                            item.end_point.row + 1,
                        )


def go_functions(path, data):
    root = GO.parse(data).root_node
    if root.has_error:
        raise ValueError(f"Cannot parse {path}")
    for node in root.named_children:
        if node.type not in ("function_declaration", "method_declaration"):
            continue
        name = node.child_by_field_name("name")
        symbol = text(name)
        receiver = node.child_by_field_name("receiver")
        if receiver:
            typ = receiver.named_children[0].child_by_field_name("type")
            symbol = text(typ).lstrip("*").split("[")[0] + "." + symbol
        loc = Location(path, symbol, node.start_point.row + 1, node.end_point.row + 1)
        # Ignore only the declared name. Keep the receiver, signature and body.
        signature = (
            data[node.start_byte : name.start_byte]
            + data[name.end_byte : node.end_byte]
        )
        yield loc, code_lines(node), hashlib.sha256(signature).hexdigest(), text(node)


def cpp_functions(path, data):
    # A comment inside a continued #define may end a tree-sitter macro
    # early and expose its braces to the enclosing function. Index these
    # by physical line and hide the replacement list from the parser.
    lines = data.split(b"\n")
    for i, line in enumerate(lines):
        macro = re.match(rb"[ \t]*#[ \t]*define[ \t]+(\w+)\(", line)
        if macro:
            end = i
            while end + 1 < len(lines) and lines[end].rstrip(b"\r").endswith(b"\\"):
                end += 1
            yield Location(path, macro[1].decode(), i + 1, end + 1)
            for j in range(i, end + 1):
                lines[j] = b""
    data = b"\n".join(lines)
    # Remove linkage and inline annotations that can hide entire classes.
    # Leave newlines intact so spans still address the Git blob.
    data = re.sub(
        rb"\b(?:COMPONENT_EXPORT\([^\n()]*\)|[A-Z_]*EXPORT(?:_PRIVATE)?|[A-Z_]*_INLINE|"
        rb"[A-Z_]*_NOINLINE|(?:ABSL|BSSL)_NAMESPACE_(?:BEGIN|END)|ZLIB_INTERNAL|"
        rb"absl_(?:nonnull|nullable)|ABSL_ATTRIBUTE_\w+|DONT_VECTORIZE|"
        rb"XXH_(?:PUBLIC_API|PRIVATE_API|NOESCAPE)|ZSTD_ALLOW_POINTER_OVERFLOW_ATTR|"
        rb"BROTLI_(?:INTERNAL|RESTRICT)|MEM_STATIC|FORCE_INLINE_TEMPLATE|"
        rb"LIFETIME_BOUND)(?!\w)",
        b" ",
        data,
    )
    # A declaration used as a for-loop condition can make the parser
    # absorb following functions into the loop. Only the condition's
    # leading auto matters to the parse, not the body or line positions.
    data = re.sub(rb"(\bfor\s*\([^;{}]*;\s*)auto[ \t]+(?=\w+\s*=)", rb"\1", data)
    data = re.sub(rb"\bSTACK_OF\((\w+)\)", rb"STACK_OF_\1", data)
    data = re.sub(rb"\bDEFINE_METHOD_FUNCTION\(\w+,[ \t]*(\w+)\)", rb"void \1()", data)
    lines = data.split(b"\n")
    stack = [CPP.parse(data).root_node]
    while stack:
        node = stack.pop()
        # Methods on local classes can be nested inside another function.
        stack.extend(reversed(node.named_children))
        if node.type == "function_definition":
            decl = node.child_by_field_name("declarator")
            while decl and decl.type != "function_declarator":
                child = decl.child_by_field_name("declarator")
                if not child and decl.type in (
                    "reference_declarator",
                    "parenthesized_declarator",
                ):
                    child = next(
                        (
                            c
                            for c in decl.named_children
                            if c.type.endswith("declarator")
                        ),
                        None,
                    )
                decl = child
            name = decl and decl.child_by_field_name("declarator")
        elif node.type == "function_declarator":
            # Preprocessor branches can break a surrounding definition. Retain
            # a parsed signature when the body ends at file-scope indentation.
            outer = node.parent
            while outer.type in ("pointer_declarator", "reference_declarator"):
                outer = outer.parent
            if outer.type == "ERROR" and re.compile(rb"\s*(?:const\s*)?\{").match(
                data, node.end_byte
            ):
                end = next(
                    (
                        i + 1
                        for i in range(node.end_point.row, len(lines))
                        if lines[i].startswith(b"}")
                    ),
                    None,
                )
                name = node.child_by_field_name("declarator")
                if end and name and name.type != "function_declarator":
                    yield Location(path, text(name), node.start_point.row + 1, end)
                continue
            if outer.type != "init_declarator" or not text(outer).endswith("= default"):
                continue
            name = node.child_by_field_name("declarator")
        else:
            continue
        if not name:
            continue
        symbol = "".join(text(name).split())
        parent = node.parent
        while parent and parent.type in (
            "field_declaration_list",
            "class_specifier",
            "struct_specifier",
        ):
            owner = parent.child_by_field_name("name")
            if owner:
                symbol = text(owner) + "::" + symbol
            parent = parent.parent
        yield Location(
            path,
            symbol,
            node.start_point.row + 1,
            node.end_point.row + bool(node.end_point.column),
        )


def read_blobs(repo, paths, revision=None):
    """Read files in one process, including from a bare or shallow repo."""
    paths = sorted(paths)
    if any("\n" in p or "\r" in p for p in paths):
        raise ValueError("Source paths must fit on one line")
    request = "".join(f"{revision or REV}:{p}\n" for p in paths).encode()
    data = subprocess.check_output(
        ["git", "cat-file", "--batch"], cwd=repo, input=request
    )
    offset = 0
    for path in paths:
        end = data.index(b"\n", offset)
        header = data[offset:end].split()
        if len(header) != 3 or header[1] != b"blob":
            raise ValueError(f"Missing file at {revision or REV}: {path}")
        offset = end + 1
        size = int(header[2])
        yield path, data[offset : offset + size]
        offset += size + 1


def header_paths(header):
    """Expand both file.{h,cc} and {a,b}.cc in port headers."""

    def expand(name):
        before, brace, rest = name.partition("{")
        if not brace:
            if name.endswith((".h", ".c", ".cc", ".inc")):
                yield name
            return
        options, _, after = rest.partition("}")
        for option in options.split(","):
            yield from expand(before + option + after)

    for name in re.findall(r"(?:[\w./-]|\{[\w.,/-]+\})+", header):
        yield from expand(name.rstrip("."))


def source_paths(repo, headers, mapped):
    # Only resolve unambiguous suffixes, e.g. quiche/quic/core/foo.{h,cc}.
    files = set(
        git(repo, "ls-tree", "-r", "--name-only", REV, "src").decode().splitlines()
    )
    suffixes = defaultdict(list)
    for path in files:
        if path.endswith((".cc", ".c", ".h", ".inc")):
            for i, c in enumerate(path):
                if c == "/":
                    suffixes[path[i + 1 :]].append(path)
    for path, header in headers.items():
        found = set()
        for name in header_paths(header):
            options = suffixes.get(name, ())
            if name in files:
                found.add(name)
            elif "src/" + name in files:
                found.add("src/" + name)
            elif len(options) == 1:
                found.add(options[0])
        for impl in list(found):
            if impl.endswith((".cc", ".c")):
                header = impl.rsplit(".", 1)[0] + ".h"
                if header in files:
                    found.add(header)
        # An upstream move can invalidate the mapping table itself. Report
        # the old path and keep the affected functions in the review.
        for source in sorted(mapped.get(path, ())):
            if source in files:
                found.add(source)
            else:
                print("Stale source mapping:", path, source)
        yield path, found


def mappings():
    table = Path(__file__).with_name("mappings.tsv")
    with table.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            yield (
                (row["go_file"], row["go_symbol"]),
                (row["source_file"], row["source_symbol"]),
            )


def normal(name):
    return name.replace("_", "").lower()


@lru_cache(None)
def suffixes(symbol):
    # Libraries commonly flatten package and type names into C entry points,
    # e.g. CBB_flush or BrotliBitReaderSetInput. Split only at word boundaries.
    name = symbol.rpartition("::")[2]
    if name.startswith("~"):
        return set()
    parts = re.split(r"_+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", name)
    return {normal("".join(parts[i:])) for i in range(1, len(parts))}


def candidates(fn, paths, explicit, index):
    """Retain all nominated definitions, including overloads and shared targets."""
    receiver, _, method = fn.symbol.rpartition(".")

    def prefer_receiver(options):
        qualified = [
            loc
            for loc in options
            if normal(receiver) == normal(loc.symbol.rpartition("::")[0])
        ]
        return qualified or options

    if explicit:
        for path, symbol in explicit:
            yield from prefer_receiver(
                [
                    loc
                    for loc in index.get(path, ())
                    if loc.symbol == symbol or loc.symbol.endswith("::" + symbol)
                ]
            )
        return

    # Exact names and C-style qualified names take precedence. Use a
    # suffix only when no definition is found, keeping tied names distinct.
    name, full = normal(method), normal(receiver + method)
    entries = [loc for path in sorted(paths) for loc in index[path]]
    exact = [
        loc
        for loc in entries
        if normal(loc.symbol.rpartition("::")[2]) in (name, full)
        or normal(loc.symbol.replace("::", "")) == name
    ]
    if exact:
        yield from prefer_receiver(exact)
        return

    variants = {v for v in (name, full) if len(v) >= 4}
    if name.startswith("new"):
        variants.add(name[3:])
    yield from prefer_receiver(
        [
            loc
            for loc in entries
            if variants & suffixes(loc.symbol)
            or (
                name.startswith("new")
                and normal(loc.symbol.rpartition("::")[2]) == name[3:]
            )
        ]
    )
