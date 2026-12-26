"""Give a generated replay script a hypothesis switch.

Every ``replay_<event>.py`` hard-codes the event's true root AS in ``CONFIG``.
To test *another* hypothesis we must change only what the attacker announces,
while the observed footprint stays keyed to the event's own root.  The patch
below does exactly that: the CONFIG (observation, calibration anchors, export
tree) is untouched, and only the injected announcement reads ``INJECT_AS``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from . import config

CONFIG_RE = re.compile(
    r"event_id='(?P<event_id>[^']*)'.*?"
    r"anomaly_type='(?P<anomaly_type>[^']*)'.*?"
    r"canonical_prefix='(?P<prefix>[^']*)'.*?"
    r"root_asn=(?P<root_asn>\d+),.*?"
    r"victim_asn=(?P<victim>None|\d+),",
    re.S,
)

HIJACK_BLOCK = '''        for prefix in resolved["anomalous_prefixes"]:
            announcement = Announcement(
                prefix=prefix,
                as_path=(config.root_asn,),
                seed_asn=config.root_asn,
                next_hop_asn=config.root_asn,
                recv_relationship=Relationships.ORIGIN,
                timestamp=Timestamps.ATTACKER.value,
            )
            announcements.append(announcement)
            audit["announcements"].append(
                {"prefix": prefix, "seed_as": config.root_asn, "type": "hijack"}
            )'''

HIJACK_BLOCK_PATCHED = '''        for prefix in resolved["anomalous_prefixes"]:
            if int(os.environ.get("REMOVE_CAUSE", "0")):
                continue
            inject = int(os.environ.get("INJECT_AS", "0")) or config.root_asn
            announcement = Announcement(
                prefix=prefix,
                as_path=(inject,),
                seed_asn=inject,
                next_hop_asn=inject,
                recv_relationship=Relationships.ORIGIN,
                timestamp=Timestamps.ATTACKER.value,
            )
            announcements.append(announcement)
            audit["announcements"].append(
                {"prefix": prefix, "seed_as": inject, "type": "hijack"}
            )'''


class UnsupportedReplay(RuntimeError):
    """The event type or script shape cannot take a hypothesis switch yet."""


LEAK_ROOT_BLOCK = """        root_obj = as_graph.as_dict[config.root_asn]
        for prefix, details in sorted(resolved["route_leak"].items()):"""

LEAK_ROOT_BLOCK_PATCHED = """        leak_inject = int(os.environ.get("INJECT_AS", "0")) or config.root_asn
        if leak_inject not in as_graph.as_dict:
            raise RuntimeError(
                f"INJECT_AS {leak_inject} is absent from the selected CAIDA graph"
            )
        root_obj = as_graph.as_dict[leak_inject]
        for prefix, details in sorted(resolved["route_leak"].items()):"""

LEAK_ANCHOR_LINE = (
    '            anchor = tuple(int(asn) for asn in details["anchor_as_path_view"])'
)

LEAK_EXTRACT_BLOCK = '''    if config.anomaly_type == "leak":
        root_obj = engine.as_graph.as_dict[config.root_asn]'''

LEAK_EXTRACT_BLOCK_PATCHED = '''    if config.anomaly_type == "leak":
        root_obj = engine.as_graph.as_dict[
            int(os.environ.get("INJECT_AS", "0")) or config.root_asn
        ]'''

LEAK_ANCHOR_LINE_PATCHED = '''            anchor = tuple(int(asn) for asn in details["anchor_as_path_view"])
            if leak_inject != config.root_asn:
                # The leaked path keeps its observed downstream shape; only the
                # AS that originates the leak changes.
                anchor = (leak_inject, *anchor[1:])
            if int(os.environ.get("REMOVE_CAUSE", "0")):
                continue'''


@dataclass(frozen=True)
class ReplayConfig:
    event_id: str
    anomaly_type: str
    prefix: str
    root_asn: int
    victim_asn: int | None


def parse_config(source: str) -> ReplayConfig:
    match = CONFIG_RE.search(source)
    if not match:
        raise UnsupportedReplay("could not parse CONFIG from replay script")
    victim_raw = match.group("victim")
    return ReplayConfig(
        event_id=match.group("event_id"),
        anomaly_type=match.group("anomaly_type"),
        prefix=match.group("prefix"),
        root_asn=int(match.group("root_asn")),
        victim_asn=None if victim_raw == "None" else int(victim_raw),
    )


def _patch_clean_verify(source: str) -> str:
    """Clear calibration-only seeds when CLEAN_VERIFY is set at run time.

    The hand-written scripts bake in observed first-hop anchors and export
    trees, which makes the simulation reproduce the observations no matter
    which cause is injected.  Verification wants the opposite: the cause must
    be the only thing that changes the footprint.
    """
    marker = 'if __name__ == "__main__":'
    if marker not in source:
        return source
    block = (
        'if os.environ.get("CLEAN_VERIFY"):\n'
        "    EVENT_ATTACK_FIRST_HOPS = ()\n"
        "    EVENT_EXPORT_TARGETS = {}\n"
        "    EVENT_CP_OVERRIDES = frozenset()\n"
        "    EVENT_PEER_OVERRIDES = frozenset()\n\n\n"
    )
    return source.replace(marker, block + marker, 1)


def _patch_drop_root_baseline(source: str) -> str:
    """Drop only the paths that *depend* on the cause, when it is removed.

    A blanket "any path containing the root" rule also removes legitimate
    transit routes: the simulation runs on a topology overlay whose edges are
    inferred from calibration paths, so a legal announcement can traverse the
    root without the cause being present.  The cause-dependent case is when the
    root itself is the *origin* of the announcement (``ann.as_path`` is
    receiver-first, so the origin is the last element).
    """
    old = (
        "            for ann in candidate_anns:\n"
        "                if ann is None:\n"
        "                    continue\n"
    )
    new = (
        "            for ann in candidate_anns:\n"
        "                if ann is None:\n"
        "                    continue\n"
        "                if int(os.environ.get(\"REMOVE_CAUSE\", \"0\")):\n"
        "                    _raw_path = [int(_x) for _x in getattr(ann, \"as_path\", ())]\n"
        "                    # receiver-first: the origin sits at the end\n"
        "                    if _raw_path and _raw_path[-1] == config.root_asn:\n"
        "                        continue\n"
    )
    if old not in source:
        return source
    return source.replace(old, new, 1)

def patch_source(source: str) -> str:
    """Return a copy of the script that honours ``INJECT_AS``."""
    cfg = parse_config(source)
    if cfg.anomaly_type == "hijack":
        return _patch_drop_root_baseline(_patch_clean_verify(_patch_hijack(source, cfg)))
    if cfg.anomaly_type == "leak":
        return _patch_drop_root_baseline(_patch_clean_verify(_patch_leak(source, cfg)))
    raise UnsupportedReplay(
        f"event {cfg.event_id} is a {cfg.anomaly_type!r} event; the hypothesis "
        "switch supports hijack and leak events only"
    )


def _patch_hijack(source: str, cfg: ReplayConfig) -> str:
    if HIJACK_BLOCK not in source:
        raise UnsupportedReplay(
            f"event {cfg.event_id}: hijack announcement block not found "
            "(script template changed)"
        )
    patched = source.replace(HIJACK_BLOCK, HIJACK_BLOCK_PATCHED)
    patched = patched.replace(
        "as_path=(first_hop_asn, config.root_asn),",
        "as_path=(first_hop_asn, inject),",
    )
    patched = patched.replace(
        '"as_path_view": [first_hop_asn, config.root_asn],',
        '"as_path_view": [first_hop_asn, inject],',
    )
    patched = patched.replace(
        "override_attacker_asns=frozenset({config.root_asn}),",
        'override_attacker_asns=frozenset({int(os.environ.get("INJECT_AS", "0")) '
        "or config.root_asn}),",
    )
    if "INJECT_AS" not in patched:
        raise UnsupportedReplay(f"event {cfg.event_id}: patch did not apply")
    return _patch_topology_guard(patched)


def _patch_topology_guard(source: str) -> str:
    """Let generated scenarios skip the hand-calibrated export-tree check.

    The shipped scripts carry per-event ``EVENT_EXPORT_TARGETS``; scenarios we
    generate from evidence cannot have them, and the checker refuses to run.
    The simulation still executes, so the check becomes opt-out.
    """
    call = "    validate_topology(config, resolved, as_graph, topology_audit)"
    if call not in source:
        return source
    guarded = (
        '    if not int(os.environ.get("REPLAY_TOLERATE_TOPOLOGY", "0")):\n'
        "        validate_topology(config, resolved, as_graph, topology_audit)"
    )
    return source.replace(call, guarded)


def _patch_leak(source: str, cfg: ReplayConfig) -> str:
    if LEAK_ROOT_BLOCK not in source or LEAK_ANCHOR_LINE not in source:
        raise UnsupportedReplay(
            f"event {cfg.event_id}: leak announcement block not found "
            "(script template changed)"
        )
    patched = source.replace(LEAK_ROOT_BLOCK, LEAK_ROOT_BLOCK_PATCHED)
    patched = patched.replace(LEAK_ANCHOR_LINE, LEAK_ANCHOR_LINE_PATCHED)
    patched = patched.replace(LEAK_EXTRACT_BLOCK, LEAK_EXTRACT_BLOCK_PATCHED)
    patched = patched.replace(
        "override_attacker_asns=frozenset({config.root_asn}),",
        'override_attacker_asns=frozenset({int(os.environ.get("INJECT_AS", "0")) '
        "or config.root_asn}),",
    )
    if "leak_inject" not in patched:
        raise UnsupportedReplay(f"event {cfg.event_id}: leak patch did not apply")
    return _patch_topology_guard(patched)


def prepared_script(event_name: str, bundle_scripts: Path | None = None) -> tuple[Path, ReplayConfig]:
    """Patch (once) and cache the replay script for an event."""
    generated = config.GENERATED_DIR / f"replay_{event_name}.py"
    sidecar = generated.with_suffix(".json")
    if generated.is_file() and sidecar.is_file():
        spec = json.loads(sidecar.read_text(encoding="utf-8"))
        declared = spec["anomaly_type"]
        return generated, ReplayConfig(
            event_id=spec["event_id"],
            anomaly_type=("hijack" if declared == "type1" else declared),
            prefix=spec["prefix"], root_asn=int(spec["root_asn"]),
            victim_asn=None if spec.get("victim_asn") is None else int(spec["victim_asn"]),
        )
    scripts_dir = bundle_scripts or config.SCRIPTS_DIR
    original = scripts_dir / f"replay_{event_name}.py"
    if not original.is_file():
        raise UnsupportedReplay(f"no replay script for {event_name}: {original}")
    source = original.read_text(encoding="utf-8")
    cfg = parse_config(source)
    config.CACHE_DIR.mkdir(parents=True, exist_ok=True)
    if 'HIJACK_FORM = "forged-origin"' in source:
        # Hand-written type-1 scripts announce (attacker, forged_origin); they
        # need the forged-origin patcher, not the plain hijack one.
        from .type1 import patch_type1_source

        patched = patch_type1_source(source)
        target = config.CACHE_DIR / f"replay_{event_name}.py"
        target.write_text(patched, encoding="utf-8")
        return target, cfg
    target = config.CACHE_DIR / f"replay_{event_name}.py"
    if not target.is_file() or target.stat().st_mtime < original.stat().st_mtime:
        target.write_text(patch_source(source), encoding="utf-8")
    return target, cfg
