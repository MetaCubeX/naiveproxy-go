"""Report source locations, structure and human review separately."""

import csv
import hashlib
import re
from collections import Counter, defaultdict
from functools import lru_cache

from tools import ROOT
from tools.upstream import REV, TREES, check_revision, git

from .source_index import (
    Location,
    candidates,
    cpp_functions,
    go_declarations,
    go_functions,
    mappings,
    normal,
    production_files,
    read_blobs,
    source_paths,
)


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        yield from csv.DictReader(f)


def write(path, fields, records):
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(fields.split())
        writer.writerows(records)


def key(row):
    return row["go_file"], row["go_symbol"]


VERDICTS = {"direct", "trace", "behavior", "different", "host", "unreviewed"}


def baseline(folder):
    previous, links = {}, defaultdict(list)
    revision = None
    if folder:
        for row in rows(folder / "functions.csv"):
            if revision is None:
                revision = row["revision"]
                if not re.fullmatch("[0-9a-f]{40}", revision):
                    raise ValueError("Expected a full upstream commit in functions.csv")
            if row["revision"] != revision or key(row) in previous:
                raise ValueError(
                    f"Mixed source revisions or duplicate function: {key(row)}"
                )
            if row["review"] not in VERDICTS:
                raise ValueError(f"Unknown review decision: {key(row)}")
            previous[key(row)] = row
        for row in rows(folder / "links.csv"):
            if row["origin"] in ("reviewed", "previous"):
                if key(row) not in previous or previous[key(row)]["review"] == "host":
                    raise ValueError(f"Unexpected source link: {key(row)}")
                go = previous[key(row)]
                start = int(go["start"])
                first = int(row["go_start"]) - start
                last = int(row["go_end"]) - start
                if not 0 <= first <= last <= int(go["end"]) - start:
                    raise ValueError(f"Bad Go range: {key(row)}")
                source = Location(
                    row["source_file"],
                    row["source_symbol"],
                    int(row["source_start"]),
                    int(row["source_end"]),
                )
                links[key(row)].append(
                    (source, first, last, row["branch"], row["origin"])
                )
    return revision, previous, links


def identify(functions, previous):
    # A unique digest may follow a move or rename. Never guess between identical
    # accessors, or copy a decision onto a function whose body has changed.
    by_digest = defaultdict(list)
    for name, row in previous.items():
        by_digest[row["digest"]].append(name)
    names = functions_by_name(functions)
    counts = Counter(digest for _, _, digest, _ in functions)
    for loc, _, digest, _ in functions:
        name = loc.file, loc.symbol
        options = by_digest[digest]
        if name in options:
            yield name, "unchanged"
        elif (
            name not in previous
            and len(options) == counts[digest] == 1
            and options[0] not in names
        ):
            yield options[0], "relocated"
        elif name in previous:
            yield name, "changed"
        else:
            yield None, "new"


def functions_by_name(functions):
    return {(loc.file, loc.symbol) for loc, *_ in functions}


CONTROL = re.compile(
    r"\b(?:if|else|while|for|switch|case|default|return|continue|goto|select)\b"
)
IGNORE = set(
    """
    this int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64 int8t int16t
    int32t int64t uint8t uint16t uint32t uint64t byte void bool char string bytes
    static const var auto unsigned double float std size sizet if else while for
    switch case default return range new make break nil nullptr true false continue
    goto select func defer struct append error err len out not ok input pass data
    str end in and or buf
""".split()  # noqa: SIM905
)


def features(source):
    # Keep these descriptive. A structural match says nothing about error paths.
    code = re.sub(
        r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|`[^`]*`|\'(?:\\.|[^\'\\])*\'',
        lambda m: "STR" if m[0][0] in "\"'" else " ",
        source,
        flags=re.DOTALL,
    )
    code = re.sub(r"(?m)^[ \t]*#.*$", "", code)
    code = re.sub(
        r"\b(?:BSSL_CHECK|assert|DCHECK\w*|DLOG\w*|QUICHE_DCHECK\w*|"
        r"TRACE_EVENT\w*|QUIC_DVLOG\w*|QUIC_DLOG\w*|QUICHE_DLOG\w*|"
        r"BROTLI_DCHECK|DEBUGLOG|QUIC_DCHECK\w*|QUICHE_DVLOG\w*|CHECK\w*)"
        r"\s*\([^;{}]*?;",
        "",
        code,
    )
    _, sep, body = code.partition("{")
    if not sep:
        body = code
    controls = ["for" if t == "while" else t for t in CONTROL.findall(body)]
    words = {
        normal(x) for x in re.findall(r"\b(?:[A-Za-z_]\w*|0x[\da-fA-F]+|\d+)\b", body)
    }
    terms = {x for x in words - IGNORE if len(x) >= 3 or x.isdigit() and int(x) > 1}
    size = sum(bool(line.strip(" \t{}();,\\\r")) for line in body.splitlines())
    return controls, terms, size


def similarity(left, right):
    a, words, n = features(left)
    b, other, m = features(right)
    # Bit-parallel longest common subsequence of control keywords.
    masks = defaultdict(int)
    for i, token in enumerate(a):
        masks[token] |= 1 << i
    state = 0
    for token in b:
        union = state | masks[token]
        state = union & ~(union - ((state << 1) | 1))
    ctl = 2 * state.bit_count() / (len(a) + len(b)) if a or b else 1
    size = (min(n, m) + 1) / (max(n, m) + 1)
    common = len(words & other)
    overlap = common / max(1, min(len(words), len(other)))
    passed = ctl >= 0.75 and size >= 0.5 and (overlap >= 0.25 or common >= 3)
    return (
        f"{ctl:.6f}",
        f"{size:.6f}",
        f"{overlap:.6f}",
        common,
        "yes" if passed else "no",
    )


def generated_inputs(repo, folder, generators, revision=None, changed=()):
    """A saved input list is valid only for the same generator and output."""

    @lru_cache(None)
    def digest(path):
        if not (ROOT / path).resolve().is_relative_to(ROOT):
            raise ValueError(f"Invalid local path: {path}")
        return hashlib.sha256((ROOT / path).read_bytes()).hexdigest()

    inputs = []
    if generators:
        from .generate import generate

        generate(repo, inputs=inputs)
    elif folder and (folder / "generated.csv").exists():
        for row in rows(folder / "generated.csv"):
            script, output = row["generator"], row["output"]
            if row["revision"] != (revision or REV):
                raise ValueError("Mismatched generated source revision")
            if row["source_file"] in changed:
                raise ValueError(
                    f"Changed input for {output}. Run review with --generators"
                )
            if (row.get("script_digest"), row.get("output_digest")) != (
                digest(script),
                digest(output),
            ):
                raise ValueError(
                    f"Changed generator or output for {output}. Run review with --generators"
                )
            if not row["source_file"].endswith("/"):
                inputs.append((row["source_file"], script, output, REV))

    if not inputs:
        return
    # Some Go headers include a Git tree ID. Even an edit outside the loaded
    # files changes that ID. Derive these dependencies for older indexes too.
    trees = TREES
    if not generators and revision and revision != REV:
        ids = git(repo, "rev-parse", *(f"{revision}:{p}" for p in TREES))
        trees = dict(zip(TREES, ids.decode().splitlines(), strict=True))
    for script, output in sorted({(s, o) for _, s, o, _ in inputs}):
        if not output.endswith(".go"):
            continue
        header = (ROOT / output).read_bytes().partition(b"package ")[0]
        for path, tree in trees.items():
            if tree.encode() in header:
                if tree != TREES[path]:
                    raise ValueError(
                        f"Changed input tree for {output}. Run review with --generators"
                    )
                inputs.append((path + "/", script, output, REV))
    for source, script, output, rev in inputs:
        yield source, script, output, rev, digest(script), digest(output)


def review(repo, folder, out, generators=False, rebase=False):
    if folder and folder.resolve() == out.resolve():
        raise ValueError("Choose a separate output directory to preserve the baseline")
    revision, previous, reviewed = baseline(folder)
    invalid, changed = {}, ()
    if rebase:
        from .changes import rebase_links

        if not revision or revision == REV:
            raise ValueError("--rebase needs a --baseline from the previous pin")
        invalid, changed = rebase_links(repo, revision, REV, reviewed)
    elif revision and revision != REV:
        raise ValueError(
            "Baseline revision differs. Use --rebase after updating the pin"
        )
    inputs = list(generated_inputs(repo, folder, generators, revision, changed))
    headers, functions, declarations = {}, [], {}
    for path in production_files():
        data = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
        headers[path] = data.partition(b"package ")[0].decode()
        if not re.search(rb"^// Code generated .* DO NOT EDIT\.$", data, re.MULTILINE):
            functions.extend(go_functions(path, data))
            declarations[path] = {d.symbol: d for d in go_declarations(path, data)}

    declared = defaultdict(list)
    mapped = defaultdict(set)
    for name, source in mappings():
        declared[name].append(source)
        mapped[name[0]].add(source[0])
    sources = dict(source_paths(repo, headers, mapped))
    names = functions_by_name(functions)
    if len(names) != len(functions):
        raise ValueError("Duplicate function in one source file")
    for name in sorted(declared.keys() - names):
        print("Stale symbol mapping:", *name)
    upstream = {p for paths in sources.values() for p in paths}
    upstream.update(loc.file for links in reviewed.values() for loc, *_ in links)
    index, lines = {}, {}
    for path, data in read_blobs(repo, upstream):
        index[path] = list(cpp_functions(path, data))
        lines[path] = data.decode("utf-8", "replace").splitlines()

    totals, locations, decisions = [], [], defaultdict(Counter)
    invalidated = []
    seen = set()
    for (go, count, digest, code), (old, change) in zip(
        functions, identify(functions, previous)
    ):
        name = go.file, go.symbol
        row = previous.get(old, {})
        seen.add(old)
        stable = change in ("unchanged", "relocated") and old not in invalid
        for loc, reason in invalid.get(old, ()):
            invalidated.append(
                (
                    *name,
                    *old,
                    row["review"],
                    loc.file,
                    loc.symbol,
                    loc.start,
                    loc.end,
                    reason,
                    revision,
                    REV,
                )
            )
        status = row["review"] if stable else "unreviewed"
        note = row["note"] if stable else ""
        anchors, automatic = set(), {}
        for loc, first, last, branch, source_origin in reviewed.get(old, []):
            if stable and source_origin == "reviewed":
                anchors.add(
                    (loc, go.start + first, go.start + last, branch, "reviewed")
                )
            else:
                anchors.add((loc, go.start, go.end, "", "previous"))
        spans = {
            (loc.file, loc.start, loc.end)
            for loc, first, last, *_ in anchors
            if (first, last) == (go.start, go.end)
        }
        for loc in candidates(go, sources[go.file], declared[name], index):
            origin = "explicit" if declared[name] else "name"
            if origin == "name" and normal(go.symbol.rpartition(".")[2]) != normal(
                loc.symbol.rpartition("::")[2]
            ):
                origin = "variant"
            span = loc.file, loc.start, loc.end
            automatic[span] = origin
            if span not in spans:
                anchors.add((loc, go.start, go.end, "", origin))
        # A getter that only returns a package variable also points at the
        # initializer. It is a navigation hint, not another function or vote.
        getter = re.search(r"\{\s*return\s+&?(\w+)\s*\}\Z", code)
        declaration = declarations[go.file].get(getter[1]) if getter else None
        confirmed = [loc for loc, *_, origin in anchors if origin == "reviewed"]
        matches, in_review = set(), set()
        for loc, first, last, branch, origin in sorted(anchors):
            if not 1 <= loc.start <= loc.end <= len(lines[loc.file]):
                raise ValueError(f"Invalid source range: {loc}")
            segment = "\n".join(lines[loc.file][loc.start - 1 : loc.end])
            scores = (
                similarity(code, segment)
                if (first, last) == (go.start, go.end)
                else ("",) * 5
            )
            candidate = (
                automatic.get((loc.file, loc.start, loc.end), "") if scores[-1] else ""
            )
            overlap = ""
            if candidate and confirmed:
                overlap = (
                    "yes"
                    if any(
                        loc.file == other.file
                        and loc.start <= other.end
                        and other.start <= loc.end
                        for other in confirmed
                    )
                    else "no"
                )
            if candidate and scores[-1] == "yes":
                span = loc.file, loc.start, loc.end
                matches.add(span)
                if overlap == "yes":
                    in_review.add(span)
            locations.append(
                (
                    *name,
                    loc.file,
                    loc.symbol,
                    loc.start,
                    loc.end,
                    origin,
                    candidate,
                    *scores,
                    first,
                    last,
                    branch,
                    declaration.symbol if declaration else "",
                    declaration.start if declaration else "",
                    overlap,
                )
            )
        if status not in ("host", "unreviewed") and not confirmed:
            raise ValueError(f"Missing reviewed source: {name}")
        buckets = (status, "all") if status == "host" else (status, "non_host", "all")
        for bucket in buckets:
            stats = decisions[bucket]
            stats["functions"] += 1
            stats["lines"] += count
            for label, hits in (
                ("located", anchors),
                ("reviewed", confirmed),
                ("candidates", automatic),
                ("matches", matches),
                ("matches_in_review", in_review),
            ):
                if hits:
                    stats[label] += 1
                    stats[label + "_lines"] += count
        totals.append(
            (
                *name,
                go.start,
                go.end,
                count,
                digest,
                change,
                status,
                note,
                len(automatic),
                len(matches),
                len(anchors),
                REV,
                *(old if change == "relocated" else ("", "")),
                len(in_review),
            )
        )
    out.mkdir(exist_ok=True, parents=True)
    write(
        out / "functions.csv",
        "go_file go_symbol start end lines digest change review note candidates structural_matches locations revision moved_from_file moved_from_symbol matches_in_review",
        totals,
    )
    write(
        out / "links.csv",
        "go_file go_symbol source_file source_symbol source_start source_end "
        "origin candidate control_order size_ratio term_overlap common_terms passes go_start go_end branch declaration declaration_line overlaps_review",
        locations,
    )
    write(out / "removed.csv", "go_file go_symbol", sorted(previous.keys() - seen))
    write(
        out / "invalidated.csv",
        "go_file go_symbol previous_go_file previous_go_symbol previous_review "
        "source_file source_symbol source_start source_end reason previous_revision revision",
        invalidated,
    )
    if not inputs:
        print("Generator inputs not indexed. Use --generators to include them.")
    write(
        out / "generated.csv",
        "source_file generator output revision script_digest output_digest",
        inputs,
    )
    # Count each function once, including every line of mixed functions.
    fields = (
        "functions lines located located_lines reviewed reviewed_lines "
        "candidates candidates_lines matches matches_lines matches_in_review matches_in_review_lines"
    )
    write(
        out / "summary.csv",
        "review " + fields,
        (
            [label, *(stats[k] for k in fields.split())]
            for label, stats in sorted(decisions.items())
        ),
    )
    all_functions = decisions["all"]
    print(
        f"{len(sources)} production files, {len(totals)} handwritten functions, "
        f"{all_functions['lines']} effective lines"
    )
    print(
        f"{all_functions['candidates']} functions with automatic candidates, "
        f"{all_functions['matches']} passing the structural filter, "
        f"{all_functions['located']} with any location"
    )
    for label, stats in sorted(decisions.items()):
        if label in VERDICTS:
            print(f"{label}: {stats['functions']} functions, {stats['lines']} lines")
    return sources


def run(args):
    repo = args.repo.resolve()
    check_revision(repo)
    if (args.out / "changes.csv").exists() and not args.to:
        raise ValueError(
            "Choose a new output directory to preserve the existing change list"
        )
    sources = review(repo, args.baseline, args.out, args.generators, args.rebase)
    if args.to:
        from .changes import changes

        changes(repo, args.to, args.out, sources)
