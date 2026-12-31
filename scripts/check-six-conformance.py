#!/usr/bin/env python3
"""Minimal zero-dependency Python 3 interoperability smoke verifier for SIX v0.1.

Dual-licensed MIT OR Apache-2.0.
Rust (`crates/seamline-check/tests/six_conformance.rs`) is the primary reference
verifier; this small stdlib-only script exists solely to prove an independent
non-Rust receiver can enforce the exact same Core §4 & registry semantics.
"""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import re
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONFORMANCE = ROOT / "conformance"
REGISTRY_RS = ROOT / "crates" / "seamline-eido" / "src" / "registry_data.rs"

VALID_DISCIPLINES = {"police", "fire", "ems", "crisis", "rescue", "other", "unknown"}
VALID_QUEUES = {
    "holding",
    "scheduled",
    "working",
    "open_unassigned",
    "closed",
    "cancelled",
    "unknown",
}
DISCLOSURE_RANK = {"withheld": 0, "unknown": 1, None: 1, "filtered": 2, "full": 3}
RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


def load_nena_registries() -> dict[str, set[str]]:
    txt = REGISTRY_RS.read_text(encoding="utf-8")
    mapping = {
        "nena:sta021.1b:3.2": "INCIDENT_TYPE_COMMON",
        "nena:sta021.1b:3.3": "INCIDENT_STATUS_COMMON",
        "nena:sta021.1b:3.5": "DISPOSITION_CODE",
        "nena:sta021.1b:3.9": "PRIMARY_UNIT_STATUS",
        "nena:sta021.1b:3.10": "SECONDARY_UNIT_STATUS",
        "nena:sta021.1b:3.11": "RESOURCE_TYPE_COMMON",
    }
    loaded: dict[str, set[str]] = {}
    for reg_id, const_name in mapping.items():
        m = re.search(rf"pub const {const_name}:.*?\[(.*?)\];", txt, re.S)
        assert m, f"missing {const_name} in {REGISTRY_RS}"
        loaded[reg_id] = set(re.findall(r'"([^"]+)"', m.group(1)))
    return loaded


REGISTRIES = load_nena_registries()


def parse_rfc3339(value: str) -> dt.datetime:
    if not isinstance(value, str) or not RFC3339_RE.match(value):
        raise ValueError(f"invalid RFC 3339 timestamp: {value!r}")
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def check_mapped_unmapped(obj: dict[str, Any], field: str, ctx: str, errors: list[str]) -> None:
    unmapped = obj.get("unmapped") is True
    has_key = field in obj
    val = obj.get(field)
    if unmapped and has_key and val is not None:
        errors.append(f"{ctx}: unmapped=true forbids non-null {field}={val!r}")
    if has_key and val is None and not unmapped:
        errors.append(f"{ctx}: {field}=null requires unmapped=true")


def check_core_and_registry_invariants(doc: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    kind = doc.get("kind")
    regs = doc.get("registries") if isinstance(doc.get("registries"), dict) else {}

    if "publishedAt" in doc:
        try:
            parse_rfc3339(doc["publishedAt"])
        except ValueError as exc:
            errors.append(str(exc))

    def check_unit(u: dict[str, Any], pfx: str, require_active: bool) -> None:
        if require_active and not isinstance(u.get("active"), bool):
            errors.append(f"{pfx}.active must be boolean")
        check_mapped_unmapped(u.get("kind", {}), "common", f"{pfx}.kind", errors)
        check_mapped_unmapped(u.get("status", {}), "primary", f"{pfx}.status", errors)

        res_reg = regs.get("resourceType")
        if res_reg in REGISTRIES:
            c = u.get("kind", {}).get("common")
            if isinstance(c, str) and c not in REGISTRIES[res_reg]:
                errors.append(f"{pfx}.kind.common {c!r} not in {res_reg}")
        pri_reg = regs.get("primaryUnitStatus")
        if pri_reg in REGISTRIES:
            c = u.get("status", {}).get("primary")
            if isinstance(c, str) and c not in REGISTRIES[pri_reg]:
                errors.append(f"{pfx}.status.primary {c!r} not in {pri_reg}")
        sec_reg = regs.get("secondaryUnitStatus")
        if sec_reg in REGISTRIES:
            for s in u.get("status", {}).get("secondary", []):
                if s not in REGISTRIES[sec_reg]:
                    errors.append(f"{pfx}.status.secondary {s!r} not in {sec_reg}")

    if kind == "incidents":
        for idx, inc in enumerate(doc.get("incidents", [])):
            pfx = f"incidents[{idx}]"
            t = inc.get("type", {})
            check_mapped_unmapped(t, "common", f"{pfx}.type", errors)
            it_reg = regs.get("incidentType")
            if it_reg in REGISTRIES and isinstance(t.get("common"), str):
                if t["common"] not in REGISTRIES[it_reg]:
                    errors.append(f"{pfx}.type.common {t['common']!r} not in {it_reg}")

            st = inc.get("status", {})
            q = st.get("queue")
            if q not in VALID_QUEUES:
                errors.append(f"{pfx}.status.queue invalid: {q!r}")
            is_reg = regs.get("incidentStatus")
            if is_reg in REGISTRIES:
                for s in st.get("common", []):
                    if s not in REGISTRIES[is_reg]:
                        errors.append(f"{pfx}.status.common {s!r} not in {is_reg}")

            prio = inc.get("priority")
            if isinstance(prio, dict) and "common" in prio:
                c = prio["common"]
                if isinstance(c, bool) or not isinstance(c, int) or not (0 <= c <= 10):
                    errors.append(f"{pfx}.priority.common must be integer 0..=10, got {c!r}")
            discs = inc.get("disciplines")
            if isinstance(discs, list):
                if not all(d in VALID_DISCIPLINES for d in discs):
                    errors.append(f"{pfx}.disciplines contains invalid value: {discs!r}")
                if "unknown" in discs and len(discs) > 1:
                    errors.append(f"{pfx}.disciplines mixes 'unknown' with known values")
            pt = inc.get("location", {}).get("point")
            if isinstance(pt, dict):
                if ("lat" in pt) != ("lon" in pt):
                    errors.append(f"{pfx}.location.point must include both lat and lon")
            for u_idx, u in enumerate(inc.get("units", [])):
                check_unit(u, f"{pfx}.units[{u_idx}]", require_active=True)
            d_reg = regs.get("disposition")
            for d_idx, d in enumerate(inc.get("dispositions", [])):
                check_mapped_unmapped(d, "common", f"{pfx}.dispositions[{d_idx}]", errors)
                if d_reg in REGISTRIES and isinstance(d.get("common"), str):
                    if d["common"] not in REGISTRIES[d_reg]:
                        errors.append(
                            f"{pfx}.dispositions[{d_idx}].common {d['common']!r} not in {d_reg}"
                        )
    elif kind == "resources":
        for idx, res in enumerate(doc.get("resources", [])):
            check_unit(res, f"resources[{idx}]", require_active=False)
    elif kind == "incident_detail":
        for idx, rep in enumerate(doc.get("safety", {}).get("reports", [])):
            if rep.get("sceneStatus") == "reported_secure":
                req = [
                    "reportedByAgency",
                    "source",
                    "scope",
                    "appliesTo",
                    "assertedAt",
                    "expiresAt",
                ]
                missing = [k for k in req if k not in rep]
                if missing:
                    errors.append(
                        f"safety.reports[{idx}] reported_secure missing required {missing}"
                    )
                if rep.get("source") not in {"dispatcher_confirmed", "on_scene_command"}:
                    errors.append(
                        f"safety.reports[{idx}] reported_secure unauthorized source {rep.get('source')!r}"
                    )
    return errors


def has_unknown_critical_extension(obj: dict[str, Any]) -> bool:
    exts = obj.get("criticalExtensions")
    return isinstance(exts, list) and len(exts) > 0


def matches_home_agency(inc: dict[str, Any], home_agency: str) -> bool:
    return any(sa.get("agency") == home_agency for sa in inc.get("servingAgencies", []))


def matches_home_units(inc: dict[str, Any], home_agency: str) -> bool:
    return any(
        u.get("agency") == home_agency and u.get("active") is True
        for u in inc.get("units", [])
    )


def domain_disclosure(obj: dict[str, Any], domain: str) -> str | None:
    return obj.get("quality", {}).get(domain, {}).get("disclosure")


def domain_allowed(roster_disc: str | None, detail_disc: str | None) -> bool:
    return (
        roster_disc != "withheld"
        and detail_disc != "withheld"
        and DISCLOSURE_RANK.get(detail_disc, 1) <= DISCLOSURE_RANK.get(roster_disc, 1)
    )


def visible_timeline_count(cached: dict[str, Any]) -> int:
    cnt = 0
    for ev in cached["detail"].get("timeline", []):
        k = ev.get("kind")
        if k == "remark" and not cached["notesSuppressed"]:
            cnt += 1
        elif k == "unit_status" and not cached["unitHistorySuppressed"]:
            cnt += 1
        elif k not in {"remark", "unit_status"} and not cached["notesSuppressed"]:
            cnt += 1
    return cnt


def evaluate_safety(
    key: tuple[str, str, str],
    feeds: dict[tuple[str, str], dict[str, Any]],
    incidents: dict[tuple[str, str, str], dict[str, Any]],
    quarantined: dict[tuple[str, str, str], int],
    details: dict[tuple[str, str, str], dict[str, Any]],
    recipient_discipline: str,
    eval_now: dt.datetime,
    stale_threshold_secs: int,
    max_future_skew_secs: int,
) -> tuple[str, bool, int]:
    if key in quarantined or key not in incidents:
        return ("unknown", False, 0)
    cached = details.get(key)
    if cached is None or cached["safetySuppressed"]:
        return ("unknown", False, 0)
    feed_meta = feeds.get((key[0], key[1]))
    if feed_meta is None or feed_meta["verifiedAt"] is None:
        return ("unknown", False, 0)
    age = eval_now - feed_meta["verifiedAt"]
    if age > dt.timedelta(seconds=stale_threshold_secs) or age < -dt.timedelta(
        seconds=max_future_skew_secs
    ):
        return ("unknown", False, 0)

    reports = cached["detail"].get("safety", {}).get("reports", [])
    active: list[str] = []
    for rep in reports:
        if rep.get("withdrawnAt"):
            continue
        exp = rep.get("expiresAt")
        if exp and eval_now >= parse_rfc3339(exp):
            continue
        applies = rep.get("appliesTo")
        if isinstance(applies, list) and recipient_discipline not in applies:
            continue
        active.append(rep["sceneStatus"])
    if not active:
        return ("unknown", False, 0)
    has_secure = "reported_secure" in active
    has_not_secure = "not_secure" in active
    has_staging = "staging_required" in active
    conflict = has_secure and (has_not_secure or has_staging)
    if has_not_secure:
        eff = "not_secure"
    elif has_staging:
        eff = "staging_required"
    elif has_secure and not conflict:
        eff = "reported_secure"
    else:
        eff = "unknown"
    return (eff, conflict, len(active))


def run_sequence(path: pathlib.Path) -> None:
    seq = json.loads(path.read_text(encoding="utf-8"))
    seq_id = seq["id"]
    home_agency = seq["homeAgency"]
    recipient_discipline = seq.get("recipientDiscipline", "fire")
    stale_threshold_secs = seq.get("staleThresholdSecs", 30)
    max_future_skew_secs = seq.get("maxFutureSkewSecs", 5)
    eval_now = parse_rfc3339(seq["evalNow"])

    feeds: dict[tuple[str, str], dict[str, Any]] = {}
    retired_generations: dict[tuple[str, str], set[str]] = {}
    incidents: dict[tuple[str, str, str], dict[str, Any]] = {}
    watermarks: dict[tuple[str, str, str], dict[str, Any]] = {}
    quarantined: dict[tuple[str, str, str], int] = {}
    details: dict[tuple[str, str, str], dict[str, Any]] = {}
    resources: dict[tuple[str, str], dict[str, Any]] = {}
    protocol_errors = 0
    critical_rejections = 0

    step_queues: list[str] = []
    step_ha: list[bool] = []
    step_hu: list[bool] = []

    expect = seq["expect"]
    target_id = expect.get("incidentId")

    for step in seq["steps"]:
        action = step["action"]
        payload = step["payload"]
        errs = check_core_and_registry_invariants(payload)
        assert not errs, f"{seq_id}: unexpected invariant errors: {errs}"

        if action == "feed":
            if has_unknown_critical_extension(payload):
                critical_rejections += 1
                continue
            pub = payload["publisher"]
            fname = payload["feed"]
            gen = payload["generation"]
            fseq = payload["sequence"]
            src = payload["source"]
            mode = src["mode"]
            coverage = src["coverage"]
            closures = src.get("closures", "unavailable")
            verified_at = parse_rfc3339(src["verifiedAt"]) if src.get("verifiedAt") else None

            fkey = (pub, fname)
            if gen in retired_generations.get(fkey, set()):
                continue

            prev_feed = feeds.get(fkey)
            if prev_feed is not None:
                if prev_feed["generation"] == gen:
                    if fseq < prev_feed["sequence"]:
                        continue
                    if fseq == prev_feed["sequence"]:
                        if prev_feed["lastPayload"] != payload:
                            protocol_errors += 1
                        continue
                else:
                    retired_generations.setdefault(fkey, set()).add(prev_feed["generation"])

            feeds[fkey] = {
                "generation": gen,
                "sequence": fseq,
                "lastPayload": payload,
                "verifiedAt": verified_at,
            }

            seen_ids: set[str] = set()
            for inc in payload["incidents"]:
                key = (pub, fname, inc["id"])
                rev = inc["revision"]
                unknown_crit = has_unknown_critical_extension(inc)

                wm = watermarks.get(key)
                if wm is not None and rev < wm["maxRevision"]:
                    seen_ids.add(inc["id"])
                    if unknown_crit:
                        critical_rejections += 1
                    continue

                if unknown_crit:
                    critical_rejections += 1
                    quarantined[key] = max(quarantined.get(key, rev), rev)
                    details.pop(key, None)
                    continue
                seen_ids.add(inc["id"])

                if key in quarantined:
                    if rev > quarantined[key]:
                        del quarantined[key]
                    else:
                        continue

                q = inc["status"]["queue"]
                if wm is not None and wm["terminalClosed"] and rev == wm["maxRevision"] and q not in {"closed", "cancelled"}:
                    continue

                derived = json.loads(json.dumps(inc))
                if wm is not None and wm["everWorked"] and q == "holding":
                    derived["status"]["queue"] = "open_unassigned"

                prev = incidents.get(key)
                if prev is not None:
                    if rev < prev["rawWire"]["revision"]:
                        continue
                    if rev == prev["rawWire"]["revision"]:
                        if prev["rawWire"] != inc:
                            protocol_errors += 1
                        continue
                    prev["rawWire"] = inc
                    prev["incident"] = derived
                    prev["mode"] = mode
                    prev["closures"] = closures
                else:
                    incidents[key] = {
                        "rawWire": inc,
                        "incident": derived,
                        "mode": mode,
                        "closures": closures,
                    }

                r_drev = inc.get("detailRevision")
                wm = watermarks.setdefault(
                    key,
                    {
                        "maxRevision": rev,
                        "maxDetailRevision": r_drev,
                        "rejectedDetailRevision": None,
                        "everWorked": False,
                        "terminalClosed": False,
                    },
                )
                if rev > wm["maxRevision"]:
                    wm["maxRevision"] = rev
                if r_drev is not None and (
                    wm["maxDetailRevision"] is None or r_drev > wm["maxDetailRevision"]
                ):
                    wm["maxDetailRevision"] = r_drev
                wm["everWorked"] = wm["everWorked"] or (q == "working")
                wm["terminalClosed"] = q in {"closed", "cancelled"}

                cached = details.get(key)
                if cached is not None:
                    min_drev = wm["maxDetailRevision"]
                    if min_drev is not None and min_drev > cached["detailRevision"]:
                        cached["notesSuppressed"] = True
                        cached["unitHistorySuppressed"] = True
                        cached["safetySuppressed"] = True
                    else:
                        if not domain_allowed(
                            domain_disclosure(inc, "notes"),
                            domain_disclosure(cached["detail"], "notes"),
                        ):
                            cached["notesSuppressed"] = True
                        if not domain_allowed(
                            domain_disclosure(inc, "unitHistory"),
                            domain_disclosure(cached["detail"], "unitHistory"),
                        ):
                            cached["unitHistorySuppressed"] = True
                        if not domain_allowed(
                            domain_disclosure(inc, "safety"),
                            domain_disclosure(cached["detail"], "safety"),
                        ):
                            cached["safetySuppressed"] = True

            if mode == "roster" and coverage == "complete":
                for k in list(incidents.keys()):
                    if k[0] == pub and k[1] == fname and k[2] not in seen_ids:
                        del incidents[k]
                        details.pop(k, None)

            if target_id:
                found = next(
                    (v for (_, _, i), v in incidents.items() if i == target_id), None
                )
                if found is not None:
                    step_queues.append(found["incident"]["status"]["queue"])
                    step_ha.append(matches_home_agency(found["incident"], home_agency))
                    step_hu.append(matches_home_units(found["incident"], home_agency))
        elif action == "detail":
            key = (payload["publisher"], payload["feed"], payload["id"])
            drev = payload["detailRevision"]
            unknown_crit = has_unknown_critical_extension(payload)
            if unknown_crit:
                critical_rejections += 1
            if key in quarantined or key not in incidents:
                continue
            roster = incidents[key]
            wm = watermarks.get(key)
            min_drev = (
                wm["maxDetailRevision"]
                if wm is not None and wm["maxDetailRevision"] is not None
                else roster["incident"].get("detailRevision")
            )
            rejected_drev = wm["rejectedDetailRevision"] if wm is not None else None
            if (min_drev is not None and drev < min_drev) or (
                rejected_drev is not None and drev <= rejected_drev
            ):
                continue
            if key in details and drev < details[key]["detailRevision"]:
                continue
            if unknown_crit:
                details.pop(key, None)
                if wm is not None and (
                    wm["rejectedDetailRevision"] is None
                    or drev > wm["rejectedDetailRevision"]
                ):
                    wm["rejectedDetailRevision"] = drev
                continue
            notes_sup = not domain_allowed(
                domain_disclosure(roster["incident"], "notes"),
                domain_disclosure(payload, "notes"),
            )
            uh_sup = not domain_allowed(
                domain_disclosure(roster["incident"], "unitHistory"),
                domain_disclosure(payload, "unitHistory"),
            )
            safety_sup = not domain_allowed(
                domain_disclosure(roster["incident"], "safety"),
                domain_disclosure(payload, "safety"),
            )
            supersedes_cache = key in details and drev > details[key]["detailRevision"]
            rejected_only_by_withholding = all(
                domain_disclosure(roster["incident"], dom) == "withheld"
                or domain_disclosure(payload, dom) == "withheld"
                for dom in ("notes", "unitHistory", "safety")
            )
            if wm is not None and (
                wm["maxDetailRevision"] is None or drev > wm["maxDetailRevision"]
            ):
                wm["maxDetailRevision"] = drev
            if notes_sup and uh_sup and safety_sup:
                if supersedes_cache or rejected_only_by_withholding:
                    details.pop(key, None)
                continue
            details[key] = {
                "detailRevision": drev,
                "detail": payload,
                "notesSuppressed": notes_sup,
                "unitHistorySuppressed": uh_sup,
                "safetySuppressed": safety_sup,
            }
        elif action == "resource_feed":
            if has_unknown_critical_extension(payload):
                critical_rejections += 1
                continue
            for res in payload["resources"]:
                resources[(res["agency"], res["id"])] = res
        else:
            raise AssertionError(f"unknown action {action}")

    if "stepQueues" in expect:
        assert step_queues == expect["stepQueues"], (seq_id, step_queues)
    if "stepHomeAgencyMatch" in expect:
        assert step_ha == expect["stepHomeAgencyMatch"], (seq_id, step_ha)
    if "stepHomeUnitsMatch" in expect:
        assert step_hu == expect["stepHomeUnitsMatch"], (seq_id, step_hu)
    if "protocolErrors" in expect:
        assert protocol_errors == expect["protocolErrors"], (seq_id, protocol_errors)
    if "criticalRejections" in expect:
        assert critical_rejections == expect["criticalRejections"], (seq_id, critical_rejections)
    for absent_id in expect.get("absentIncidentIds", []):
        assert not any(i == absent_id for (_, _, i) in incidents), (seq_id, absent_id)
    for q_id in expect.get("quarantinedIncidentIds", []):
        assert any(i == q_id for (_, _, i) in quarantined), (seq_id, q_id)
    for nq_id in expect.get("notQuarantinedIncidentIds", []):
        assert not any(i == nq_id for (_, _, i) in quarantined), (seq_id, nq_id)
        assert any(i == nq_id for (_, _, i) in incidents), (seq_id, nq_id)

    if target_id:
        target_key, stored = next(
            (k, v) for k, v in incidents.items() if k[2] == target_id
        )
        inc = stored["incident"]
        if "finalRevision" in expect:
            assert inc["revision"] == expect["finalRevision"]
        if "finalQueue" in expect:
            assert inc["status"]["queue"] == expect["finalQueue"]
        if "finalQueueNot" in expect:
            assert inc["status"]["queue"] != expect["finalQueueNot"]
        if "cachedDetailSuppressed" in expect:
            cached = details.get(target_key)
            notes_sup = cached["notesSuppressed"] if cached is not None else True
            vis = visible_timeline_count(cached) if cached is not None else 0
            assert notes_sup is expect["cachedDetailSuppressed"]
            assert vis == expect["visibleTimelineCount"]
        if "agedObservation" in expect:
            threshold = seq.get("observationAgeThresholdSecs", 3600)
            is_aged = (
                stored["mode"] == "observations"
                and stored["closures"] == "unavailable"
                and (eval_now - parse_rfc3339(inc["updatedAt"])) >= dt.timedelta(seconds=threshold)
            )
            assert is_aged is expect["agedObservation"]
        if "unitsProvenEmpty" in expect:
            uq = inc.get("quality", {}).get("units", {})
            proven = (
                len(inc.get("units", [])) == 0
                and uq.get("capture") == "complete"
                and uq.get("disclosure") == "full"
            )
            assert proven is expect["unitsProvenEmpty"]
        if "unmappedTypeFlagged" in expect:
            flagged = inc["type"].get("common") is None and inc["type"].get("unmapped") is True
            assert flagged is expect["unmappedTypeFlagged"]
        if "eidoExportBlocked" in expect:
            blocked = inc["type"].get("common") is None
            assert blocked is expect["eidoExportBlocked"]

    for inc_id, want in expect.get("detailAssertions", {}).items():
        key = ("cad.harlowcounty911.example", want["feed"], inc_id)
        cached = details.get(key)
        notes_sup = cached["notesSuppressed"] if cached is not None else True
        vis = visible_timeline_count(cached) if cached is not None else 0
        if "cachedDetailSuppressed" in want:
            assert notes_sup is want["cachedDetailSuppressed"], (seq_id, inc_id, notes_sup)
        if "visibleTimelineCount" in want:
            assert vis == want["visibleTimelineCount"], (seq_id, inc_id, vis)

    for inc_id, want in expect.get("safetyEvaluations", {}).items():
        key = ("cad.harlowcounty911.example", want["feed"], inc_id)
        eff, conflict, cnt = evaluate_safety(
            key,
            feeds,
            incidents,
            quarantined,
            details,
            recipient_discipline,
            eval_now,
            stale_threshold_secs,
            max_future_skew_secs,
        )
        assert eff == want["effectiveStatus"], (seq_id, inc_id, eff)
        assert conflict is want["conflict"], (seq_id, inc_id, conflict)
        assert cnt == want["activeReportCount"], (seq_id, inc_id, cnt)

    if "resourceCount" in expect:
        assert len(resources) == expect["resourceCount"]
        keys = sorted(f"{ag}/{rid}" for ag, rid in resources)
        assert keys == expect["resourceKeys"]


def main() -> int:
    valid_files = sorted((CONFORMANCE / "valid").glob("*.json"))
    invalid_files = sorted((CONFORMANCE / "invalid").glob("*.json"))
    seq_files = sorted((CONFORMANCE / "sequences").glob("*.json"))

    for path in valid_files:
        doc = json.loads(path.read_text(encoding="utf-8"))
        errs = check_core_and_registry_invariants(doc)
        assert not errs, f"valid fixture {path.name} failed: {errs}"

    for path in invalid_files:
        doc = json.loads(path.read_text(encoding="utf-8"))
        errs = check_core_and_registry_invariants(doc)
        assert errs, f"invalid fixture {path.name} unexpectedly passed!"

    for path in seq_files:
        run_sequence(path)

    print(
        f"SIX v0.1 Python smoke conformance OK: "
        f"{len(valid_files)} valid, {len(invalid_files)} invalid rejected, "
        f"{len(seq_files)} adversarial sequences passed."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
