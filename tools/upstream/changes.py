"""Find the effect of an upstream Git diff on reviewed source ranges."""

import re
from collections import defaultdict
from dataclasses import replace

from tools import ROOT

from . import REV, git
from .review import key, rows, write
from .source_index import go_declarations, normal, read_blobs

HUNK = re.compile(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$", re.MULTILINE)


def diff(repo, target, source=None):
    raw = git(
        repo,
        "-c",
        "diff.relative=false",
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--raw",
        "-z",
        "-M",
        "-p",
        "-U0",
        "--inter-hunk-context=0",
        source or REV,
        target,
        "--",
    )
    if not raw:
        return
    # NUL-terminated names avoid relying on the quoting in patch headers.
    metadata, patches = raw.split(b"\0\0", 1)
    names = iter(metadata.split(b"\0"))
    for patch in re.split(rb"^diff --git ", patches, flags=re.MULTILINE)[1:]:
        change = next(names).split()[-1].decode()
        path = next(names).decode()
        new = next(names).decode() if change[0] in "RC" else path
        hunks = HUNK.findall(patch)
        for start, count, new_start, new_count, title in hunks:
            yield (
                change,
                path,
                new,
                int(start),
                int(count or 1),
                int(new_start),
                int(new_count or 1),
                title.decode("utf-8", "replace").strip(),
            )
        if not hunks:  # Binary, permission-only or rename-only change.
            yield change, path, new, 0, 0, 0, 0, ""
    if next(names, None) is not None:
        raise ValueError("Git patch and name counts differ")


def touches(start, count, first, last):
    # For an insertion Git names the old line *before* the new text. Do not
    # silently assign an insertion between two functions to either one.
    if not count:
        return first <= start < last
    return start <= last and start + count > first


def translate(loc, hunks, before, after):
    """Only move an intact range. Never search for a similar replacement."""
    shift = 0
    for status, _, _, start, count, _, added, _ in hunks:
        if status != "M":
            return None, status
        if not count and not added:
            return None, "binary or mode change"
        if touches(start, count, loc.start, loc.end):
            return None, "edited"
        if added > count:
            # Git can fold an insertion into an adjacent replacement.
            left = start - 1 if count else start
            if left + count == loc.start - 1 or left == loc.end:
                return None, "adjacent insertion"
        if start < loc.start:
            shift += added - count
    moved = replace(loc, start=loc.start + shift, end=loc.end + shift)
    old, old_data = before[loc.file]
    new, new_data = after[loc.file]
    if not 1 <= loc.start <= loc.end <= len(old):
        raise ValueError(f"Invalid baseline range: {loc}")
    segment = old[loc.start - 1 : loc.end]
    if moved.start < 1 or segment != new[moved.start - 1 : moved.end]:
        return None, "content mismatch"
    # An edit can introduce an identical overload or move repeated code.
    # Include the leading line boundary and check overlapping occurrences.
    needle = b"\n" + b"".join(segment)
    for data in (old_data, new_data):
        if data.find(needle) != data.rfind(needle):
            return None, "ambiguous"
    return moved, ""


def rebase_links(repo, source, target, links):
    edits = defaultdict(list)
    for hunk in diff(repo, target, source):
        edits[hunk[1]].append(hunk)
    files = {
        loc.file
        for entries in links.values()
        for loc, *_ in entries
        if loc.file in edits and edits[loc.file][0][0] == "M"
    }

    def read(rev):
        return {
            p: (data.splitlines(keepends=True), b"\n" + data)
            for p, data in read_blobs(repo, files, rev)
        }

    before, after = read(source), read(target)
    invalid = defaultdict(list)
    for name, entries in links.items():
        updated = []
        for loc, *rest in entries:
            if loc.file in edits:
                moved, reason = translate(loc, edits[loc.file], before, after)
                if reason:
                    if rest[-1] == "reviewed":
                        invalid[name].append((loc, reason))
                    continue
                loc = moved
            updated.append((loc, *rest))
        links[name] = updated
    return invalid, edits.keys()


def declarations(files, lines, start, count):
    # A constexpr initializer may start on the preceding line. Keep these as
    # hints, since a same-named Go declaration need not have the same role.
    first = start - 1
    if first and lines[first - 1].rstrip().endswith("="):
        first -= 1
    text = "\n".join(lines[first : start + count - 1])
    names = {
        normal(s)
        for s in re.findall(r"\b(?:k(?=[A-Z]))?(\w+)\s*(?:\[[^]\n]*\]\s*)?=(?!=)", text)
    }
    if not names:
        return
    for path in sorted(files):
        for loc in go_declarations(path, (ROOT / path).read_bytes()):
            if normal(loc.symbol) in names:
                yield path, loc.symbol, loc.start


def affected(links, start, count):
    """Prefer the narrowest reviewed spans without discarding sibling hits."""
    reviewed = {key(r) for r in links if r["origin"] == "reviewed"}
    hits = defaultdict(list)
    for row in links:
        name = key(row)
        if name in reviewed and row["origin"] in ("explicit", "name", "variant"):
            # A reviewed range in this file can select a specific overload
            # or the client subset of a much larger function.
            continue
        first, last = int(row["source_start"]), int(row["source_end"])
        if touches(start, count, first, last):
            hits[name].append((first, last, row))

    for name, matches in hits.items():
        for first, last, row in matches:
            if any(
                other["origin"] == "reviewed"
                and other["branch"]
                and first <= lo <= hi <= last
                and ((lo, hi) != (first, last) or not row["branch"])
                for lo, hi, other in matches
            ):
                continue
            yield (
                row["origin"],
                *name,
                int(row["go_start"]),
                int(row["go_end"]),
                row["source_symbol"],
                row["branch"],
            )
            if row.get("declaration"):
                line = int(row["declaration_line"])
                yield (
                    "declaration",
                    row["go_file"],
                    row["declaration"],
                    line,
                    line,
                    row["source_symbol"],
                    "initializer",
                )


def changes(repo, revision, out, sources):
    target = (
        git(repo, "rev-parse", "--verify", "--end-of-options", revision + "^{commit}")
        .decode()
        .strip()
    )
    by_file, links, generated = defaultdict(set), defaultdict(list), defaultdict(list)
    for path, paths in sources.items():
        for src in paths:
            by_file[src].add(path)
    host = {key(r) for r in rows(out / "functions.csv") if r["review"] == "host"}
    for row in rows(out / "links.csv"):
        if key(row) not in host:
            links[row["source_file"]].append(row)
    # A cross-file reference to one feature flag does not make a Go file
    # a candidate for all changes in the file that defines the flag.
    for source, entries in links.items():
        if not by_file[source]:
            by_file[source].update(r["go_file"] for r in entries)
    if (out / "generated.csv").exists():
        for row in rows(out / "generated.csv"):
            generated[row["source_file"]].append(row)
    trees = [p for p in generated if p.endswith("/")]

    hunks = list(diff(repo, target))
    inputs = {h[1] for h in hunks if h[1] in by_file and h[4]}
    texts = {
        p: data.decode("utf-8", "replace").splitlines()
        for p, data in read_blobs(repo, inputs)
    }
    impacts = []
    for hunk in hunks:
        _change, path, _, start, count, *_ = hunk
        hits = set(affected(links[path], start, count))
        # A declaration and its already reviewed consumers can both change.
        if count and path in texts:
            for file, name, line in declarations(
                by_file[path], texts[path], start, count
            ):
                hits.add(("declaration", file, name, line, line, "", ""))
        if not hits and not generated[path]:
            for file in by_file[path]:
                hits.add(("file", file, "", 0, 0, "", ""))
        for row in generated[path]:
            hits.add(("generator", row["output"], "", 0, 0, "", row["generator"]))
        for tree in trees:
            if path.startswith(tree):
                for row in generated[tree]:
                    hits.add(
                        ("generator", row["output"], "", 0, 0, tree, row["generator"])
                    )
        if not hits:
            hits.add(("unmapped", "", "", 0, 0, "", ""))
        for hit in sorted(hits):
            impacts.append((*hunk, *hit, target))
    write(
        out / "changes.csv",
        "status source_file target_file old_line old_count new_line new_count context "
        "origin go_file go_symbol go_line go_end source_symbol branch target_revision",
        impacts,
    )
    print(
        f"{len(hunks)} changes across {len({h[1] for h in hunks})} files -> {out / 'changes.csv'}"
    )
