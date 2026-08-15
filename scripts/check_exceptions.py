#!/usr/bin/env python3
"""Validate the policy exception register and enforce expiry.

Every security control eventually meets a case it cannot accommodate. The question is not
whether exceptions exist — they always do — but whether they are visible, owned, justified
and temporary.

The failure mode this guards against is the permanent temporary exception: a waiver added
during an incident with the intention of removing it next sprint, still present three years
later, with nobody left who remembers why. This script makes that impossible by failing the
build the day a waiver expires.

Exit codes:
    0  register is valid, nothing expired
    1  register is invalid, or one or more exceptions have expired
    2  the register file is missing or unreadable

Usage:
    python3 scripts/check_exceptions.py policy/exceptions.yaml
    python3 scripts/check_exceptions.py policy/exceptions.yaml --emit-json build/exceptions.json
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

# An exception longer than this is not an exception, it is a decision to accept the risk
# permanently — which should be a change to the policy, discussed on its own merits, not a
# waiver buried in a register.
MAX_DURATION_DAYS = 90

# Warn this far ahead so there is time to either fix the underlying issue or renew
# deliberately, rather than discovering it when the build goes red.
WARN_WINDOW_DAYS = 14

MIN_JUSTIFICATION_CHARS = 30

REQUIRED_FIELDS = ("id", "rule", "resource", "justification", "owner", "approved_by", "expires")

ID_PATTERN = re.compile(r"^EXC-\d{3,}$")
RULE_PATTERN = re.compile(r"^[A-Z0-9]{2,6}-\d{3}$")


class RegisterError(Exception):
    """The register itself is malformed."""


@dataclass(frozen=True)
class Finding:
    level: str  # "error" or "warning"
    exception_id: str
    message: str

    def render(self) -> str:
        return f"[{self.level.upper()}] {self.exception_id}: {self.message}"


def _as_date(value: Any, field: str, exception_id: str) -> dt.date:
    if isinstance(value, dt.date) and not isinstance(value, dt.datetime):
        return value
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, str):
        try:
            return dt.date.fromisoformat(value)
        except ValueError as exc:
            raise RegisterError(
                f"{exception_id}: {field} must be an ISO date (YYYY-MM-DD), got {value!r}"
            ) from exc
    raise RegisterError(f"{exception_id}: {field} must be a date, got {type(value).__name__}")


def validate_entry(entry: dict[str, Any], today: dt.date) -> list[Finding]:
    """Validate one exception. Returns findings; raises only on structural damage."""
    findings: list[Finding] = []
    exception_id = str(entry.get("id", "<no id>"))

    missing = [f for f in REQUIRED_FIELDS if not entry.get(f)]
    if missing:
        raise RegisterError(f"{exception_id}: missing required field(s): {', '.join(missing)}")

    if not ID_PATTERN.match(exception_id):
        raise RegisterError(f"{exception_id}: id must look like EXC-001")

    rule = str(entry["rule"])
    if not RULE_PATTERN.match(rule):
        raise RegisterError(f"{exception_id}: rule must look like SG-001, got {rule!r}")

    justification = str(entry["justification"]).strip()
    if len(justification) < MIN_JUSTIFICATION_CHARS:
        # "temporary" and "needed for testing" are not justifications. Requiring real prose
        # is a low bar, but it is enough to make someone think about whether they mean it.
        raise RegisterError(
            f"{exception_id}: justification must be at least {MIN_JUSTIFICATION_CHARS} "
            f"characters explaining why the control cannot be satisfied and what compensates "
            f"for it, got {len(justification)}"
        )

    owner = str(entry["owner"])
    if not owner.startswith("@"):
        raise RegisterError(f"{exception_id}: owner must be a GitHub handle starting with @")

    if str(entry["approved_by"]) == owner:
        # Self-approval makes the approval field decorative.
        raise RegisterError(
            f"{exception_id}: approved_by must differ from owner; an exception should not "
            f"be approved by the person requesting it"
        )

    expires = _as_date(entry["expires"], "expires", exception_id)
    created = _as_date(entry.get("created", today), "created", exception_id)

    if expires <= created:
        raise RegisterError(f"{exception_id}: expires must be after created")

    duration = (expires - created).days
    if duration > MAX_DURATION_DAYS:
        raise RegisterError(
            f"{exception_id}: duration is {duration} days, which exceeds the "
            f"{MAX_DURATION_DAYS}-day maximum. An exception this long is a policy change; "
            f"propose it as one."
        )

    days_left = (expires - today).days
    if days_left < 0:
        findings.append(
            Finding(
                "error",
                exception_id,
                f"expired {abs(days_left)} day(s) ago on {expires.isoformat()}. "
                f"Fix the underlying issue ({rule} on {entry['resource']}) or renew the "
                f"exception deliberately with a fresh approval.",
            )
        )
    elif days_left <= WARN_WINDOW_DAYS:
        findings.append(
            Finding(
                "warning",
                exception_id,
                f"expires in {days_left} day(s) on {expires.isoformat()}. "
                f"Owner {owner} should resolve or renew it.",
            )
        )

    return findings


def load_register(path: Path) -> list[dict[str, Any]]:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"exception register not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise RegisterError(f"{path} is not valid YAML: {exc}") from exc

    if raw is None:
        return []
    if not isinstance(raw, dict) or "exceptions" not in raw:
        raise RegisterError(f"{path} must contain a top-level 'exceptions' key")

    entries = raw["exceptions"] or []
    if not isinstance(entries, list):
        raise RegisterError(f"{path}: 'exceptions' must be a list")

    ids = [str(e.get("id")) for e in entries]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise RegisterError(f"duplicate exception id(s): {', '.join(sorted(duplicates))}")

    return entries


def check(entries: list[dict[str, Any]], today: dt.date) -> list[Finding]:
    findings: list[Finding] = []
    for entry in entries:
        findings.extend(validate_entry(entry, today))
    return findings


def to_policy_input(entries: list[dict[str, Any]], today: dt.date) -> list[dict[str, str]]:
    """Render the register into the shape the Rego policies consume.

    Expired exceptions are omitted. That is what makes expiry meaningful: once the date
    passes, the waiver stops suppressing the finding as well as failing this check, so an
    ignored red build does not quietly keep the exemption alive.
    """
    active = []
    for entry in entries:
        expires = _as_date(entry["expires"], "expires", str(entry["id"]))
        if expires >= today:
            active.append({"rule": str(entry["rule"]), "resource": str(entry["resource"])})
    return active


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("register", type=Path, nargs="?", default=Path("policy/exceptions.yaml"))
    parser.add_argument("--emit-json", type=Path, help="Write active exceptions for Conftest.")
    parser.add_argument("--today", type=str, help="Override today's date (ISO). For testing.")
    args = parser.parse_args(argv)

    today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()

    try:
        entries = load_register(args.register)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except RegisterError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    try:
        findings = check(entries, today)
    except RegisterError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    for finding in findings:
        print(finding.render())

    if args.emit_json:
        args.emit_json.parent.mkdir(parents=True, exist_ok=True)
        payload = to_policy_input(entries, today)
        args.emit_json.write_text(json.dumps({"exceptions": payload}, indent=2), encoding="utf-8")
        print(f"wrote {len(payload)} active exception(s) to {args.emit_json}")

    errors = [f for f in findings if f.level == "error"]
    warnings = [f for f in findings if f.level == "warning"]

    print(
        f"\n{len(entries)} exception(s) registered, "
        f"{len(errors)} expired, {len(warnings)} expiring soon."
    )

    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
