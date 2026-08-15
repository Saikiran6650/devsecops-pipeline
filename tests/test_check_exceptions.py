"""Tests for the exception register validator.

Written against `unittest` rather than pytest so they run with nothing installed but PyYAML.
A validator that gates every other security control should not itself be blocked by a
missing test dependency.

Run: python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from check_exceptions import (  # noqa: E402
    MAX_DURATION_DAYS,
    RegisterError,
    check,
    load_register,
    main,
    to_policy_input,
    validate_entry,
)

TODAY = dt.date(2026, 8, 9)


def entry(**overrides):
    base = {
        "id": "EXC-001",
        "rule": "SG-001",
        "resource": "module.legacy.*",
        "justification": (
            "The vendor appliance cannot support Session Manager and is scheduled for "
            "replacement. Access is restricted at the network ACL in the meantime."
        ),
        "owner": "@saikiran",
        "approved_by": "@platform-lead",
        "created": dt.date(2026, 8, 1),
        "expires": dt.date(2026, 9, 1),
    }
    base.update(overrides)
    return base


class TestValidEntries(unittest.TestCase):
    def test_a_well_formed_entry_produces_no_findings(self):
        self.assertEqual(validate_entry(entry(), TODAY), [])

    def test_an_iso_date_string_is_accepted(self):
        # PyYAML parses unquoted dates into date objects but quoted ones into strings.
        # Both spellings appear in real files, so both must work.
        self.assertEqual(validate_entry(entry(expires="2026-09-01"), TODAY), [])


class TestExpiry(unittest.TestCase):
    def test_an_expired_exception_is_an_error(self):
        findings = validate_entry(
            entry(created=dt.date(2026, 6, 1), expires=dt.date(2026, 8, 1)), TODAY
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].level, "error")
        self.assertIn("expired 8 day(s) ago", findings[0].message)

    def test_an_exception_expiring_soon_is_a_warning(self):
        findings = validate_entry(entry(expires=dt.date(2026, 8, 15)), TODAY)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].level, "warning")
        self.assertIn("expires in 6 day(s)", findings[0].message)

    def test_an_exception_expiring_today_is_not_yet_an_error(self):
        # Expiry is end-of-day. Failing someone's build on the morning of the deadline is
        # needlessly hostile.
        findings = validate_entry(entry(expires=TODAY), TODAY)
        self.assertEqual(findings[0].level, "warning")

    def test_an_exception_expiring_tomorrow_warns(self):
        findings = validate_entry(entry(expires=dt.date(2026, 8, 10)), TODAY)
        self.assertEqual(findings[0].level, "warning")


class TestStructuralValidation(unittest.TestCase):
    def test_a_missing_field_is_rejected(self):
        broken = entry()
        del broken["owner"]
        with self.assertRaises(RegisterError) as ctx:
            validate_entry(broken, TODAY)
        self.assertIn("owner", str(ctx.exception))

    def test_a_thin_justification_is_rejected(self):
        with self.assertRaises(RegisterError) as ctx:
            validate_entry(entry(justification="temporary"), TODAY)
        self.assertIn("justification", str(ctx.exception))

    def test_self_approval_is_rejected(self):
        with self.assertRaises(RegisterError) as ctx:
            validate_entry(entry(approved_by="@saikiran"), TODAY)
        self.assertIn("approved_by", str(ctx.exception))

    def test_an_over_long_duration_is_rejected(self):
        with self.assertRaises(RegisterError) as ctx:
            validate_entry(
                entry(created=dt.date(2026, 1, 1), expires=dt.date(2026, 12, 31)), TODAY
            )
        self.assertIn(str(MAX_DURATION_DAYS), str(ctx.exception))

    def test_expiry_before_creation_is_rejected(self):
        with self.assertRaises(RegisterError):
            validate_entry(
                entry(created=dt.date(2026, 8, 1), expires=dt.date(2026, 7, 1)), TODAY
            )

    def test_a_malformed_id_is_rejected(self):
        with self.assertRaises(RegisterError):
            validate_entry(entry(id="exception-1"), TODAY)

    def test_a_malformed_rule_id_is_rejected(self):
        with self.assertRaises(RegisterError):
            validate_entry(entry(rule="no-such-rule"), TODAY)

    def test_an_owner_without_a_handle_is_rejected(self):
        with self.assertRaises(RegisterError):
            validate_entry(entry(owner="saikiran"), TODAY)


class TestRegisterLoading(unittest.TestCase):
    def _write(self, text: str) -> Path:
        tmp = Path(tempfile.mkdtemp()) / "exceptions.yaml"
        tmp.write_text(text, encoding="utf-8")
        return tmp

    def test_an_empty_register_is_valid(self):
        self.assertEqual(load_register(self._write("exceptions: []")), [])

    def test_a_completely_empty_file_is_valid(self):
        self.assertEqual(load_register(self._write("")), [])

    def test_a_missing_top_level_key_is_rejected(self):
        with self.assertRaises(RegisterError):
            load_register(self._write("waivers: []"))

    def test_duplicate_ids_are_rejected(self):
        text = """
exceptions:
  - id: EXC-001
    rule: SG-001
    resource: "a"
    justification: "a justification long enough to satisfy the minimum length rule"
    owner: "@a"
    approved_by: "@b"
    expires: 2026-09-01
  - id: EXC-001
    rule: SG-002
    resource: "b"
    justification: "another justification long enough to satisfy the minimum length"
    owner: "@a"
    approved_by: "@b"
    expires: 2026-09-01
"""
        with self.assertRaises(RegisterError) as ctx:
            load_register(self._write(text))
        self.assertIn("duplicate", str(ctx.exception).lower())

    def test_a_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            load_register(Path("/nonexistent/exceptions.yaml"))


class TestPolicyInput(unittest.TestCase):
    def test_active_exceptions_are_emitted(self):
        payload = to_policy_input([entry()], TODAY)
        self.assertEqual(payload, [{"rule": "SG-001", "resource": "module.legacy.*"}])

    def test_expired_exceptions_are_omitted(self):
        # This is what makes expiry bite. Once the date passes the waiver stops suppressing
        # the finding, so an ignored red build does not quietly keep the exemption alive.
        payload = to_policy_input(
            [entry(created=dt.date(2026, 5, 1), expires=dt.date(2026, 7, 1))], TODAY
        )
        self.assertEqual(payload, [])


class TestExitCodes(unittest.TestCase):
    def _register(self, text: str) -> Path:
        tmp = Path(tempfile.mkdtemp()) / "exceptions.yaml"
        tmp.write_text(text, encoding="utf-8")
        return tmp

    def test_a_clean_register_exits_zero(self):
        path = self._register("exceptions: []")
        self.assertEqual(main([str(path), "--today", "2026-08-09"]), 0)

    def test_an_expired_register_exits_one(self):
        text = """
exceptions:
  - id: EXC-001
    rule: SG-001
    resource: "module.legacy.*"
    justification: "a justification that is definitely long enough to pass validation"
    owner: "@saikiran"
    approved_by: "@platform-lead"
    created: 2026-06-01
    expires: 2026-07-01
"""
        path = self._register(text)
        self.assertEqual(main([str(path), "--today", "2026-08-09"]), 1)

    def test_a_missing_register_exits_two(self):
        self.assertEqual(main(["/nonexistent/exceptions.yaml"]), 2)

    def test_emit_json_writes_active_exceptions(self):
        text = """
exceptions:
  - id: EXC-001
    rule: SG-001
    resource: "module.legacy.*"
    justification: "a justification that is definitely long enough to pass validation"
    owner: "@saikiran"
    approved_by: "@platform-lead"
    created: 2026-08-01
    expires: 2026-09-01
"""
        path = self._register(text)
        out = path.parent / "build" / "exceptions.json"
        main([str(path), "--today", "2026-08-09", "--emit-json", str(out)])
        payload = json.loads(out.read_text())
        self.assertEqual(payload["exceptions"][0]["rule"], "SG-001")


if __name__ == "__main__":
    unittest.main()
