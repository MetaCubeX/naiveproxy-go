"""Regression tests for the optional upstream review command."""

import hashlib
import io
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from . import REV, changes, review, source_index
from .review import rows, write
from .source_index import Location, candidates, cpp_functions, go_functions


def functions(path, text):
    return list(go_functions(path, ("package p\n" + text).encode()))


class SourceIndexTest(unittest.TestCase):
    def test_ambiguous_rename_and_changed_receiver(self):
        old = functions(
            "a.go", "func A() int { return 7 }\nfunc B() int { return 7 }\n"
        )
        prior = {(f.file, f.symbol): {"digest": digest} for f, _, digest, _ in old}
        new = functions("b.go", "func C() int { return 7 }\n")
        self.assertEqual(list(review.identify(new, prior)), [(None, "new")])
        self.assertEqual(
            list(review.identify(old, {("c.go", "C"): prior["a.go", "A"]})),
            [(None, "new"), (None, "new")],
        )
        method = functions("c.go", "func (c *T) A() int { return 7 }\n")
        self.assertNotEqual(method[0][2], old[0][2])

    def test_overloads_and_macro_ranges(self):
        cpp = b"""#define STEP(x) \\
    /* include closing brace } */ (x)
class X {
 public:
  int Read(int i) { return i; }
  int Read() { return 1; }
};
int Y::Read() { return 2; }
"""
        index = {"s.h": list(cpp_functions("s.h", cpp))}
        self.assertIn(Location("s.h", "STEP", 1, 2), index["s.h"])
        go = Location("x.go", "X.Read", 1, 2)
        self.assertEqual([f.start for f in candidates(go, ["s.h"], [], index)], [5, 6])
        named = [("s.h", "X::Read"), ("s.h", "Y::Read")]
        self.assertEqual([f.start for f in candidates(go, [], named, index)], [5, 6, 8])

    def test_declaration_in_loop_condition(self):
        cpp = b"""bool A() {
  for (size_t i = 0; auto value = Next(&i);) {
    if (value) { return true; }
  }
  return false;
}
void X::B(int arg) { Work(); }
"""
        self.assertEqual(
            list(cpp_functions("s.cc", cpp)),
            [
                Location("s.cc", "A", 1, 6),
                Location("s.cc", "X::B", 7, 7),
            ],
        )

    def test_flattened_names(self):
        names = [
            "CBB_flush",
            "BrotliBitReaderSetInput",
            "BrotliSetInput",
            "ResetInput",
            "X::~Widget",
        ]
        index = {"a.h": [Location("a.h", n, i, i) for i, n in enumerate(names, 1)]}

        def matches(name):
            return [
                c.symbol
                for c in candidates(Location("a.go", name, 1, 2), index, [], index)
            ]

        self.assertEqual(matches("CBB.Flush"), ["CBB_flush"])
        self.assertEqual(matches("bitReader.setInput"), names[1:3])
        self.assertEqual(matches("NewWidget"), [])

    def test_structure_does_not_compare_operators(self):
        a = "func A() bool { return left < right }"
        b = "bool A() { return left > right; }"
        self.assertEqual(review.similarity(a, b)[-1], "yes")
        self.assertEqual(review.similarity(a, "void A() { break; }")[-1], "no")

    def test_many_to_many_and_insertions(self):
        def link(name, start, end, go, branch="", origin="reviewed"):
            return {
                "go_file": "a.go",
                "go_symbol": name,
                "go_start": go,
                "go_end": go + 1,
                "source_symbol": "Read",
                "source_start": start,
                "source_end": end,
                "origin": origin,
                "branch": branch,
            }

        links = [
            link("A", 5, 22, 1),
            link("A", 6, 20, 2, "loop"),
            link("A", 9, 10, 4, "first"),
            link("A", 11, 15, 8, "second"),
            link("A", 24, 26, 1, origin="explicit"),
            link("B", 8, 12, 30),
        ]
        hits = lambda start, count: {
            r[3] for r in changes.affected(links, start, count)
        }
        self.assertEqual(hits(9, 3), {4, 8, 30})
        self.assertEqual(hits(9, 0), {4, 30})
        self.assertEqual(hits(10, 0), {2, 30})
        self.assertFalse(hits(22, 0))
        self.assertFalse(hits(24, 1))  # A different overload.


class ReviewTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.enterContext(patch.object(review, "ROOT", self.root))
        self.enterContext(patch.object(changes, "ROOT", self.root))
        self.enterContext(redirect_stdout(io.StringIO()))

    def test_passing_candidate_outside_reviewed_overload(self):
        data = b"bool Read() { return Reference(); }\nbool Read(int key) { return Cached(key); }\n"
        (self.root / "a.go").write_text(
            "package p\nfunc Read() bool { return Cached(key) }\n", encoding="utf8"
        )
        self.enterContext(
            patch.object(review, "production_files", return_value=["a.go"])
        )
        self.enterContext(patch.object(review, "mappings", return_value=[]))
        self.enterContext(
            patch.object(review, "source_paths", return_value=[("a.go", {"read.cc"})])
        )
        self.enterContext(
            patch.object(review, "read_blobs", return_value=[("read.cc", data)])
        )
        before, after = self.root / "before", self.root / "after"
        review.review(self.root, None, before)
        links = list(rows(before / "links.csv"))
        self.assertEqual([row["passes"] for row in links], ["no", "yes"])
        links[0]["origin"] = "reviewed"
        write(before / "links.csv", " ".join(links[0]), (r.values() for r in links))
        review.review(self.root, before, after)
        links = list(rows(after / "links.csv"))
        self.assertEqual([row["overlaps_review"] for row in links], ["yes", "no"])
        record = next(rows(after / "functions.csv"))
        self.assertEqual(record["structural_matches"], "1")
        self.assertEqual(record["matches_in_review"], "0")
        self.assertEqual(record["review"], "unreviewed")

    def test_move_then_edit(self):
        data = b"void Run() {\n  Check();\n}\n"
        self.enterContext(patch.object(review, "mappings", return_value=[]))
        self.enterContext(
            patch.object(
                review,
                "source_paths",
                side_effect=lambda _, h, mapped: [(p, {"run.cc"}) for p in h],
            )
        )
        self.enterContext(
            patch.object(review, "read_blobs", return_value=[("run.cc", data)])
        )

        def scan(name, code, out, prior=None):
            (self.root / name).write_text("package p\n" + code, encoding="utf8")
            with patch.object(review, "production_files", return_value=[name]):
                review.review(self.root, prior, out)
            return list(rows(out / "functions.csv")), list(rows(out / "links.csv"))

        fn = "func Run() {\n  // work\n  Check()\n}\nfunc Host() {}\n"
        original, moved, changed, again = (self.root / n for n in ["o", "m", "c", "a"])
        items, links = scan("a.go", fn, original)
        self.assertEqual(items[0]["lines"], "3")
        self.assertEqual(items[0]["review"], "unreviewed")
        items[0].update(review="different", note="reviewed exception")
        items[1].update(review="host", note="Go hook")
        links[0].update(origin="reviewed", go_start="4", go_end="4", branch="check")
        for name, entries in [("functions", items), ("links", links)]:
            write(
                original / (name + ".csv"),
                " ".join(entries[0]),
                (r.values() for r in entries),
            )
        text = "\n\n" + fn.replace("Run", "Renamed")
        items, links = scan("b.go", text, moved, original)
        self.assertEqual([r["review"] for r in items], ["different", "host"])
        self.assertEqual(items[0]["change"], "relocated")
        self.assertEqual(items[0]["moved_from_symbol"], "Run")
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["go_start"], "6")
        self.assertEqual(links[0]["branch"], "check")
        totals = {r["review"]: r for r in rows(moved / "summary.csv")}
        self.assertEqual(totals["all"]["lines"], "4")
        self.assertEqual(totals["non_host"]["lines"], "3")
        self.assertEqual(totals["host"]["lines"], "1")
        self.assertEqual(totals["different"]["matches"], "0")
        text = text.replace("Check()", "Changed()")
        for out, prior in [(changed, moved), (again, changed)]:
            items, links = scan("b.go", text, out, prior)
            self.assertEqual(items[0]["review"], "unreviewed")
            self.assertFalse(items[0]["note"])
            self.assertEqual(links[0]["origin"], "previous")
            self.assertFalse(links[0]["branch"])
        with self.assertRaises(ValueError):
            review.review(self.root, moved, moved)

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "core.autocrlf=false", *args], cwd=self.root
        )

    def commit(self):
        self.git("add", ".")
        self.git(
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--no-gpg-sign",
            "-qm",
            "test",
        )
        return self.git("rev-parse", "HEAD").decode().strip()

    def test_git_diff(self):
        self.git("init", "-q")
        before = self.root / "before.cc"
        before.write_bytes(b"void A() {\n  Check();\n}\n")
        (self.root / "deleted.h").write_bytes(b"int n;\n")
        (self.root / "table.bin").write_bytes(b"\0old")
        old = self.commit()
        after = self.root / "after name.cc"
        before.rename(after)
        after.write_bytes(b"void A() {\n  Check();\n  Added();\n}\n")
        (self.root / "deleted.h").unlink()
        (self.root / "added.h").write_bytes(b"int x;\n")
        (self.root / "table.bin").write_bytes(b"\0new")
        new = self.commit()
        with patch.object(changes, "REV", old), patch.object(source_index, "REV", old):
            hunks = {r[1]: r for r in changes.diff(self.root, new)}
            self.assertEqual(hunks["before.cc"][2:7], ("after name.cc", 2, 0, 3, 1))
            self.assertEqual(hunks["deleted.h"][0], "D")
            self.assertEqual(hunks["added.h"][0], "A")
            self.assertEqual(hunks["table.bin"][3:7], (0, 0, 0, 0))
            self.assertFalse(list(changes.diff(self.root, old)))
            self.assertIn(
                b"Check()",
                dict(source_index.read_blobs(self.root, ["before.cc"]))["before.cc"],
            )

    def test_rebase_keeps_only_intact_ranges(self):
        self.git("init", "-q")
        src = self.root / "src"
        src.mkdir()
        code = (
            b"// a\n// b\nvoid Shift() {\n  Start();\n  Finish();\n}\n"
            b"void Caller() {}\n// separate\nvoid Edited() { Old(); }\n"
            b"void Edge() {}\nvoid Duplicate() {}\n// last\n"
        )
        (src / "a.cc").write_bytes(code)
        (src / "flag.h").write_bytes(b"bool enabled = false;\n")
        (src / "lost.cc").write_bytes(b"void Lost() {}\n")
        (src / "move.cc").write_bytes(b"void Moved() {}\n")
        old = self.commit()
        (src / "a.cc").write_bytes(
            b"// prefix\n"
            + code.replace(b"Old();", b"New();").replace(
                b"void Edge()", b"// insert\nvoid Edge()"
            )
            + b"void Duplicate() {}\n"
        )
        (src / "flag.h").write_bytes(b"bool enabled = true;\n")
        (src / "lost.cc").unlink()
        (src / "move.cc").rename(src / "renamed.cc")
        new = self.commit()
        names = ("Shift", "Caller", "Edited", "Edge", "Duplicate", "Lost", "Moved")
        go = self.root / "a.go"
        go.write_text(
            "// src/a.cc src/lost.cc src/move.cc\npackage p\n"
            + "".join(f"func {n}() {{\n  Start()\n}}\n" for n in names),
            encoding="utf8",
        )
        self.enterContext(
            patch.object(review, "production_files", return_value=["a.go"])
        )
        self.enterContext(
            patch.object(
                review,
                "mappings",
                return_value=[(("a.go", "Moved"), ("src/move.cc", "Moved"))],
            )
        )
        base, out = self.root / "base", self.root / "out"
        with patch.object(review, "REV", old), patch.object(source_index, "REV", old):
            review.review(self.root, None, base)
        items = list(rows(base / "functions.csv"))
        links = list(rows(base / "links.csv"))
        by_name = {r["go_symbol"]: r for r in links}
        for item in items:
            item.update(review="direct", note="checked")
        for link in links:
            link["origin"] = "reviewed"
        links.append(
            dict(
                by_name["Shift"],
                source_start=4,
                source_end=4,
                go_start=4,
                go_end=4,
                branch="start",
            )
        )
        links.append(
            dict(
                by_name["Caller"],
                source_file="src/flag.h",
                source_symbol="enabled",
                source_start=1,
                source_end=1,
            )
        )
        for name, entries in [("functions", items), ("links", links)]:
            write(
                base / (name + ".csv"),
                " ".join(entries[0]),
                (r.values() for r in entries),
            )

        with patch.object(review, "REV", new), patch.object(source_index, "REV", new):
            with self.assertRaisesRegex(ValueError, "--rebase"):
                review.review(self.root, base, out)
            review.review(self.root, base, out, rebase=True)
            with self.assertRaisesRegex(ValueError, "previous pin"):
                review.review(self.root, out, base, rebase=True)
            again = self.root / "again"
            review.review(self.root, out, again)
        reasons = {r["go_symbol"]: r["reason"] for r in rows(out / "invalidated.csv")}
        self.assertEqual(
            reasons,
            {
                "Caller": "edited",
                "Edited": "edited",
                "Edge": "adjacent insertion",
                "Duplicate": "ambiguous",
                "Lost": "D",
                "Moved": "R100",
            },
        )
        for folder in (out, again):
            for row in rows(folder / "functions.csv"):
                self.assertEqual(row["revision"], new)
                checked = row["go_symbol"] == "Shift"
                self.assertEqual(row["review"], "direct" if checked else "unreviewed")
                self.assertEqual(row["note"], "checked" if checked else "")
            links = list(rows(folder / "links.csv"))
            kept = [r for r in links if r["origin"] == "reviewed"]
            self.assertEqual(
                [(r["source_start"], r["branch"]) for r in kept],
                [("4", ""), ("5", "start")],
            )
            self.assertTrue(
                any(
                    r["go_symbol"] == "Caller" and r["origin"] == "previous"
                    for r in links
                )
            )

    def test_cached_generator(self):
        inputs = self.root / "generated.csv"
        (self.root / "gen.py").write_bytes(b"")
        (self.root / "table.bin").write_bytes(b"")
        write(
            inputs,
            "source_file generator output revision script_digest output_digest",
            [["src/input", "gen.py", "table.bin", REV, "stale", "stale"]],
        )
        with self.assertRaisesRegex(ValueError, "--generators"):
            list(review.generated_inputs(None, self.root, False))
        with self.assertRaisesRegex(ValueError, "Changed input"):
            list(review.generated_inputs(None, self.root, False, REV, {"src/input"}))

    def test_generated_header_depends_on_tree(self):
        self.git("init", "-q")
        tree = self.root / "src/lib"
        tree.mkdir(parents=True)
        (tree / "input").write_bytes(b"constant")
        old = self.commit()
        oid = self.git("rev-parse", "HEAD:src/lib").decode().strip()
        (tree / "other.cc").write_bytes(b"// unrelated to the table")
        new = self.commit()
        changed = self.git("rev-parse", "HEAD:src/lib").decode().strip()

        script = self.root / "gen.py"
        output = self.root / "table.go"
        script.write_bytes(b"")
        output.write_bytes(f"// Source {oid}\npackage p\n".encode())
        write(
            self.root / "generated.csv",
            "source_file generator output revision script_digest output_digest",
            [
                [
                    "src/lib/input",
                    script.name,
                    output.name,
                    old,
                    hashlib.sha256(script.read_bytes()).hexdigest(),
                    hashlib.sha256(output.read_bytes()).hexdigest(),
                ]
            ],
        )
        with (
            patch.object(review, "REV", old),
            patch.object(review, "TREES", {"src/lib": oid}),
        ):
            inputs = list(review.generated_inputs(self.root, self.root, False, old))
            self.assertEqual([r[0] for r in inputs], ["src/lib/input", "src/lib/"])
        with (
            patch.object(review, "REV", new),
            patch.object(review, "TREES", {"src/lib": changed}),
            self.assertRaisesRegex(ValueError, "Changed input tree"),
        ):
            list(review.generated_inputs(self.root, self.root, False, old))
