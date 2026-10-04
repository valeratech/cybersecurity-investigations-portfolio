#!/usr/bin/env python3
"""Unit tests for check-schema.py.

Locked constraints, as for test_publication_safety.py: fixture documents exist only as
Python string literals in this file, and every test builds a temporary tree outside the
repository containing a byte-identical copy of check-schema.py (the checker anchors to
its own directory). The minimal case below validates cleanly in strict mode.

Run from the repository root:
    python3 -m unittest discover -s tests -q
"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = (ROOT / "check-schema.py").read_bytes()
CASE = "cyber_range_investigations/001-minimal-case"
FIELDS = [("Document Type", "Case Overview"), ("Case Title", "Minimal Case"), ("Case ID", "001-minimal-case"),
          ("Documentation Started", "2026-01-01"), ("Documentation Last Updated", "2026-01-02"),
          ("Author", "Test Author"), ("Time Standard", "UTC"), ("Source Platform", "CyberDefenders CyberRange")]
BREAK = "\x20\x20"   # two-space Markdown line break, required on every metadata line by the schema
SCOPE = ("This investigation was conducted as a structured CyberRange question set using the artifacts available "
         "within the range. The investigation concluded when the final question was answered. Evidence or analysis "
         "outside the scope of those questions was not collected and is not treated as missing or pending "
         "investigative work.")
MINIMAL = ("# Investigation Report – Case 001: Minimal Case\n\n" + "".join(f"**{k}:** {v}{BREAK}\n" for k, v in FIELDS)
           + "\n## Investigation Scope\n\n" + SCOPE + "\n"
           + "\n## 1. Case Contents\n\n- [Case overview](README.md)\n"
           + "\n## 2. Overview\n\nA minimal case.\n"
           + "\n## 3. Environment & Tools Used\n\n- A tool\n"
           + "\n## 4. Evidence Collected\n\n- An artifact\n"
           + "\n## 5. Analysis & Findings\n\n### 5.1 A Finding (Q1)\n\nA value.\n"
           + "\n## 6. Case Status\n\n**Status:** Complete\n")
ROOT_README = "| Case | Investigation | Platform | Status | Final Report | Timeline | IOCs |\n|---|---|---|---|---|---|---|\n"


def root_row(title="Minimal Case", status="Complete"):
    return ROOT_README + f"| 001 | [{title}]({CASE}/README.md) | CyberDefenders | {status} | - | - | - |\n"


def run(files, *args, cases_dir=True):
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "check-schema.py").write_bytes(SOURCE)
        if cases_dir:
            (Path(td) / "cyber_range_investigations").mkdir()
        for name, content in files.items():
            p = Path(td) / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        p = subprocess.run([sys.executable, "-B", str(Path(td) / "check-schema.py"), *args],
                           capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr


def with_body(extra):
    return MINIMAL.replace("## 1. Case Contents", extra + "\n\n## 1. Case Contents", 1)


class Schema(unittest.TestCase):
    def test_minimal_case_is_clean_in_strict_mode(self):
        rc, out = run({f"{CASE}/README.md": MINIMAL}, "--strict")
        self.assertEqual(rc, 0, out)
        self.assertIn("Schema violations : 0", out)

    def test_violation_fails_strict_but_not_advisory(self):
        doc = MINIMAL.replace("CyberDefenders CyberRange", "Some Other Platform")
        rc_strict, out = run({f"{CASE}/README.md": doc}, "--strict")
        rc_advisory, _ = run({f"{CASE}/README.md": doc})
        self.assertEqual(rc_strict, 1, out)
        self.assertEqual(rc_advisory, 0)
        self.assertIn("Source Platform", out)

    def test_bracketed_variant_outside_inline_code_is_a_violation(self):
        rc, out = run({f"{CASE}/README.md": with_body("A value <REDACTED - withheld> here.")}, "--strict")
        self.assertEqual(rc, 1, out)
        self.assertIn("outside inline code", out)

    def test_bracketed_variant_inside_inline_code_is_non_canonical(self):
        rc, out = run({f"{CASE}/README.md": with_body("A value `<REDACTED - withheld>` here.")}, "--strict")
        self.assertEqual(rc, 1, out)
        self.assertIn("non-canonical redaction token", out)

    def test_canonical_token_in_inline_code_passes(self):
        rc, out = run({f"{CASE}/README.md": with_body("A value `<REDACTED>` here.")}, "--strict")
        self.assertEqual(rc, 0, out)

    def test_no_case_documents_is_fatal(self):
        rc, out = run({}, "--strict")
        self.assertEqual(rc, 1, out)
        self.assertIn("no case documents found", out)

    def test_missing_cases_directory_fails(self):
        rc, out = run({}, cases_dir=False)
        self.assertNotEqual(rc, 0, out)


class ReadmeStandard(unittest.TestCase):
    """docs/SCHEMA.md "README Standard": rules RS-1 to RS-6 (violations, so strict mode fails)"""

    def strict(self, files):
        return run(files, "--strict")

    def assertViolation(self, files, text):
        rc, out = self.strict(files)
        self.assertEqual(rc, 1, out)
        self.assertIn(text, out)

    def test_rs1_h1_must_follow_the_standard(self):
        doc = MINIMAL.replace("# Investigation Report – Case 001: Minimal Case", "# Minimal Case", 1)
        self.assertViolation({f"{CASE}/README.md": doc}, "H1 must be")

    def test_rs1_h1_must_carry_the_case_title(self):
        doc = MINIMAL.replace("Case 001: Minimal Case", "Case 001: Another Title", 1)
        self.assertViolation({f"{CASE}/README.md": doc}, "H1 must be")

    def test_rs2_required_section_missing(self):
        doc = MINIMAL.replace("\n## 3. Environment & Tools Used\n\n- A tool\n", "\n")
        self.assertViolation({f"{CASE}/README.md": doc}, "required section 'environment & tools used' is missing")

    def test_rs2_required_sections_out_of_order(self):
        doc = MINIMAL.replace("## 2. Overview", "## 2. Evidence Collected@").replace("## 4. Evidence Collected", "## 4. Overview")
        doc = doc.replace("## 2. Evidence Collected@", "## 2. Evidence Collected")
        self.assertViolation({f"{CASE}/README.md": doc}, "out of order")

    def test_rs2_case_status_must_be_terminal(self):
        self.assertViolation({f"{CASE}/README.md": MINIMAL + "\n## 7. Afterword\n\nText.\n"}, "terminal section")

    def test_rs3_valid_mixed_label_passes(self):
        doc = MINIMAL.replace("### 5.1 A Finding (Q1)", "### 5.1 A Finding (Q1, Q3–Q5)")
        rc, out = self.strict({f"{CASE}/README.md": doc})
        self.assertEqual(rc, 0, out)

    def test_rs3_hyphen_range_is_not_canonical(self):
        doc = MINIMAL.replace("(Q1)", "(Q1-Q3)")
        self.assertViolation({f"{CASE}/README.md": doc}, "not in the canonical form")

    def test_rs3_descending_label(self):
        doc = MINIMAL.replace("(Q1)", "(Q3, Q1)")
        self.assertViolation({f"{CASE}/README.md": doc}, "not strictly ascending")

    def test_rs3_two_question_range_must_be_a_list(self):
        doc = MINIMAL.replace("(Q1)", "(Q1–Q2)")
        self.assertViolation({f"{CASE}/README.md": doc}, "adjacent questions")

    def test_rs3_question_labelled_twice(self):
        doc = MINIMAL.replace("A value.\n", "A value.\n\n### 5.2 Another Finding (Q1)\n\nMore.\n")
        self.assertViolation({f"{CASE}/README.md": doc}, "labelled on more than one heading")

    def test_rs4_case_status_holds_only_status(self):
        doc = MINIMAL.replace("**Status:** Complete\n", "**Status:** Complete" + BREAK + "\n**Confidence Level:** High\n")
        self.assertViolation({f"{CASE}/README.md": doc}, "holds only the Status field")

    def test_rs5_root_index_agreeing_passes(self):
        rc, out = self.strict({f"{CASE}/README.md": MINIMAL, "README.md": root_row()})
        self.assertEqual(rc, 0, out)

    def test_rs5_root_index_title_mismatch(self):
        self.assertViolation({f"{CASE}/README.md": MINIMAL, "README.md": root_row(title="Minimal Case — Variant")},
                             "must equal its Case Title")

    def test_rs5_root_index_status_mismatch(self):
        self.assertViolation({f"{CASE}/README.md": MINIMAL, "README.md": root_row(status="In Progress")},
                             "disagrees with its Case Status")

    def test_rs6_scope_statement_missing(self):
        doc = MINIMAL.replace("\n## Investigation Scope\n\n" + SCOPE + "\n", "")
        self.assertViolation({f"{CASE}/README.md": doc}, "canonical Investigation Scope exactly once")

    def test_rs6_scope_statement_altered(self):
        doc = MINIMAL.replace("was not collected", "was never collected")
        self.assertViolation({f"{CASE}/README.md": doc}, "canonical Investigation Scope exactly once")

    def test_rs6_scope_statement_duplicated(self):
        meta = "".join(f"**{k}:** {v}{BREAK}\n" for k, v in [("Document Type", "Evidence Inventory"), ("Case ID", "001-minimal-case"),
                                                             ("Time Standard", "UTC"), ("Source Platform", "CyberDefenders CyberRange")])
        inv = "# Evidence Inventory\n\n" + meta + "\n## Investigation Scope\n\n" + SCOPE + "\n\n## Evidence Register\n\n- An artifact\n\n## Usage Notes\n\n- None\n"
        self.assertViolation({f"{CASE}/README.md": MINIMAL, f"{CASE}/evidence-metadata/evidence-inventory.md": inv},
                             "canonical Investigation Scope exactly once")


class StatusAuthority(unittest.TestCase):
    """docs/SCHEMA.md, Status authority: explicit Status fields outside the case overview agree with it"""

    def inventory(self, status_line, in_metadata=False):
        meta = [("Document Type", "Evidence Inventory"), ("Case ID", "001-minimal-case"), ("Time Standard", "UTC"),
                ("Source Platform", "CyberDefenders CyberRange")]
        if in_metadata:
            meta.insert(2, ("Status", status_line))          # schema order: Document Type, Case ID, Status, ...
        block = "".join(f"**{k}:** {v}{BREAK}\n" for k, v in meta)
        body = "" if in_metadata else f"**Status:** {status_line}\n\n"
        return "# Evidence Inventory\n\n" + block + "\n## Evidence Register\n\n" + body + "- An artifact\n\n## Usage Notes\n\n- None\n"

    README = MINIMAL.replace("- [Case overview](README.md)\n",
                             "- [Case overview](README.md)\n- [Evidence inventory](evidence-metadata/evidence-inventory.md)\n")

    def test_agreeing_body_status_passes(self):
        rc, out = run({f"{CASE}/README.md": self.README, f"{CASE}/evidence-metadata/evidence-inventory.md": self.inventory("Complete")}, "--strict")
        self.assertEqual(rc, 0, out)

    def test_disagreeing_body_status_is_a_violation(self):
        rc, out = run({f"{CASE}/README.md": self.README, f"{CASE}/evidence-metadata/evidence-inventory.md": self.inventory("In Progress")}, "--strict")
        self.assertEqual(rc, 1, out)
        self.assertIn("disagrees with the case overview's Case Status", out)
        self.assertIn("Schema violations : 1", out)

    def test_disagreeing_metadata_status_is_a_violation(self):
        rc, out = run({f"{CASE}/README.md": self.README,
                       f"{CASE}/evidence-metadata/evidence-inventory.md": self.inventory("In Progress", in_metadata=True)}, "--strict")
        self.assertEqual(rc, 1, out)
        self.assertIn("metadata Status 'In Progress' disagrees", out)
        self.assertIn("Schema violations : 1", out)


if __name__ == "__main__":
    unittest.main()
