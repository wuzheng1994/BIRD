"""Add forged-origin (type-1) support to the replay templates.

Type-1 events keep the legitimate origin and forge it with an attacker AS in the
penultimate position (``A V``).  Their replay scripts differ from plain hijack
scripts: they branch on ``is_forged_origin_hijack()`` and announce
``(root, forged_origin)``.  This module patches that block so the injected AS and
the cause-removal arm work the same way as in the hijack case.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from . import config
from .patcher import ReplayConfig, UnsupportedReplay, _patch_clean_verify, _patch_topology_guard, parse_config

TYPE1_TEMPLATE = "replay_20220203_fp.py"

FORGED_BLOCK = '''        for prefix in resolved["anomalous_prefixes"]:
            if is_forged_origin_hijack():
                forged = forged_origin_as()
                announcement = Announcement(
                    prefix=prefix,
                    as_path=(config.root_asn, forged),
                    seed_asn=config.root_asn,
                    next_hop_asn=config.root_asn,
                    recv_relationship=Relationships.ORIGIN,
                    timestamp=Timestamps.ATTACKER.value,
                )
                announcements.append(announcement)
                audit["announcements"].append(
                    {
                        "prefix": prefix,
                        "seed_as": config.root_asn,
                        "type": "type1_forged_origin_hijack",
                        "as_path_view": [config.root_asn, forged],
                        "forged_origin_as": forged,
                    }
                )'''

FORGED_BLOCK_PATCHED = '''        for prefix in resolved["anomalous_prefixes"]:
            if int(os.environ.get("REMOVE_CAUSE", "0")):
                continue
            if is_forged_origin_hijack():
                forged = forged_origin_as()
                inject = int(os.environ.get("INJECT_AS", "0")) or config.root_asn
                announcement = Announcement(
                    prefix=prefix,
                    as_path=(inject, forged),
                    seed_asn=inject,
                    next_hop_asn=inject,
                    recv_relationship=Relationships.ORIGIN,
                    timestamp=Timestamps.ATTACKER.value,
                )
                announcements.append(announcement)
                audit["announcements"].append(
                    {
                        "prefix": prefix,
                        "seed_as": inject,
                        "type": "type1_forged_origin_hijack",
                        "as_path_view": [inject, forged],
                        "forged_origin_as": forged,
                    }
                )'''

SHIM_TYPE1 = '''if SPEC["anomaly_type"] == "type1":
    _module.HIJACK_FORM = "forged-origin"
    _module.FORGED_ORIGIN_ASN = int(SPEC["victim_asn"])
'''


def patch_type1_source(source: str) -> str:
    cfg = parse_config(source)
    if "HIJACK_FORM" not in source:
        raise UnsupportedReplay(
            f"event {cfg.event_id}: template does not implement forged-origin hijack"
        )
    if FORGED_BLOCK not in source:
        raise UnsupportedReplay(
            f"event {cfg.event_id}: forged-origin announcement block not found"
        )
    patched = source.replace(FORGED_BLOCK, FORGED_BLOCK_PATCHED)
    patched = patched.replace(
        "override_attacker_asns=frozenset({config.root_asn}),",
        'override_attacker_asns=frozenset({int(os.environ.get("INJECT_AS", "0")) '
        "or config.root_asn}),",
    )
    if "INJECT_AS" not in patched:
        raise UnsupportedReplay(f"event {cfg.event_id}: type-1 patch did not apply")
    return _patch_clean_verify(_patch_topology_guard(patched))


def template_path() -> Path:
    original = config.SCRIPTS_DIR / TYPE1_TEMPLATE
    if not original.is_file():
        raise FileNotFoundError(f"type-1 template not found: {original}")
    config.CACHE_DIR.mkdir(parents=True, exist_ok=True)
    target = config.CACHE_DIR / "_template_type1.py"
    if not target.is_file() or target.stat().st_mtime < original.stat().st_mtime:
        target.write_text(patch_type1_source(original.read_text(encoding="utf-8")),
                          encoding="utf-8")
    return target
