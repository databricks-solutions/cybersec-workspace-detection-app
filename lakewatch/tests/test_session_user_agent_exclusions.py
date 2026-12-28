"""Static checks for the session-hijacking and denied-IP notebooks and the Genie session functions.

A user agent is set by the caller, so a user-agent exclusion must never drop a row on its own. Every exclusion keyed
on a Databricks user agent must be AND-ed with a private source address (the only case where it is meant to apply),
and the platform-egress join must use the same normalized address on both sides. The notebooks and the Genie SQL port
must agree, so these checks read the text of each file.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PY_NOTEBOOKS = [
    ROOT / "base/detections/behavioral/session_hijacking_multi_device.py",
    ROOT / "base/detections/behavioral/session_hijacking_session_count.py",
    ROOT / "base/detections/behavioral/session_hijacking_frequent_logins.py",
    ROOT / "base/detections/event-based/attempted_logon_from_denied_ip.py",
]
SQL_FILE = ROOT / "genie-agent/functions/04_sessions_and_config.sql"
SESSION_SQL_PRIVATE_FILTERS = 3   # the three session functions in 04_sessions_and_config.sql

# A UA exclusion in Python: F.coalesce(user_agent).rlike(<ua list>) AND-ed with the private source address.
PY_UA_SCOPED = re.compile(
    r'\.rlike\(known_ua_regex\)\s*&\s*(?:F\.)?col\("source_ip_address"\)\.rlike\(private_ip_regex\)')
# A UA exclusion in SQL: NOT (COALESCE(a.user_agent, '') RLIKE '<ua list>' AND a.source_ip_address RLIKE '<private>').
SQL_UA_SCOPED = re.compile(
    r"AND NOT \(COALESCE\(a\.user_agent, ''\) RLIKE '[^']*'\s*AND a\.source_ip_address RLIKE '[^']*'\)")
SQL_UA_ANY = re.compile(r"COALESCE\(a\.user_agent, ''\) RLIKE")
PORT_STRIP = "^([0-9]+[.][0-9]+[.][0-9]+[.][0-9]+):[0-9]+$"
FULL_PRIVATE_MARKERS = ["^(::ffff:)?", "169[.]254[.]", "^[fF][cCdD][0-9a-fA-F]*:", "^[fF][eE][89abAB][0-9a-fA-F]*:", "^::1$"]


def _read(path: Path) -> str:
    return path.read_text()


def test_python_ua_exclusions_are_anded_with_a_private_source():
    for path in PY_NOTEBOOKS:
        text = _read(path)
        uses = text.count(".rlike(known_ua_regex)")
        scoped = len(PY_UA_SCOPED.findall(text))
        assert uses >= 1, f"{path.name}: no user-agent exclusion found; update this test if it was removed"
        assert scoped == uses, (
            f"{path.name}: {uses - scoped} user-agent exclusion(s) are not AND-ed with a private source address")


def test_sql_ua_exclusions_are_anded_with_a_private_source():
    text = _read(SQL_FILE)
    uses = len(SQL_UA_ANY.findall(text))
    scoped = len(SQL_UA_SCOPED.findall(text))
    assert uses == SESSION_SQL_PRIVATE_FILTERS, f"expected {SESSION_SQL_PRIVATE_FILTERS} user-agent exclusions, found {uses}"
    assert scoped == uses, f"{uses - scoped} user-agent exclusion(s) in {SQL_FILE.name} are not AND-ed with a private source"


def test_no_bare_user_agent_exclusion_in_the_session_files():
    # The old form, a user-agent exclusion with no source condition, must not come back.
    for path in PY_NOTEBOOKS:
        assert not re.search(r"~F\.coalesce\(F\.col\(\"user_agent\"\)[^\n]*\.rlike\(known_ua_regex\)\)\s*\\?\s*$",
                             _read(path), re.M), f"{path.name} has a bare user-agent filter"
    assert not re.search(r"AND NOT COALESCE\(a\.user_agent, ''\) RLIKE", _read(SQL_FILE)), \
        f"{SQL_FILE.name} has a bare user-agent exclusion"


def test_platform_join_keys_are_normalized_on_both_sides():
    # platform_ips is keyed by the address without its port; the flow side must strip the port the same way.
    for path in PY_NOTEBOOKS:
        text = _read(path)
        if "platform_ips" not in text:
            continue
        assert "F.col(\"source_ip_address\") == F.col(\"platform_ip\")" not in text, \
            f"{path.name}: anti-join compares the raw source address with the stripped platform address"
        assert "port_strip_re" in text, f"{path.name}: no port strip defined"
        assert re.search(r'regexp_replace\(F\.col\("source_ip_address"\), port_strip_re, "\$1"\) == F\.col\("platform_ip"\)',
                         text), f"{path.name}: anti-join does not normalize the source address"
    text = _read(SQL_FILE)
    assert "ON a.source_ip_address = platform.ip" not in text, "raw source address joined to the platform CTE"
    assert text.count(f"regexp_replace(a.source_ip_address, '{PORT_STRIP}', '$1') = platform.ip") == SESSION_SQL_PRIVATE_FILTERS
    assert text.count(f"regexp_replace(p.source_ip_address, '{PORT_STRIP}', '$1') AS ip") == SESSION_SQL_PRIVATE_FILTERS


def test_private_regex_is_full_ipv4_and_ipv6_in_the_session_files():
    for path in PY_NOTEBOOKS + [SQL_FILE]:
        text = _read(path)
        if path.suffix == ".py" and "private_ip_regex" not in text:
            continue
        for marker in FULL_PRIVATE_MARKERS:
            assert marker in text, f"{path.name}: private regex lacks {marker}"
        assert "(?i)f[cd][0-9a-f]{2}:" not in text and "(?i)f[cd]" not in text, \
            f"{path.name}: IPv4-only or fc/fd-only private regex remains"
