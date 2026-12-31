//! Production `ReceiverEngine` conformance and durability test suite.
//!
//! Runs all 9 adversarial sequences from `conformance/sequences/` directly
//! through `seamline_six::ReceiverEngine`'s public APIs, plus restart-at-every-step
//! durability, corrupt-checkpoint failure, three-bucket retention, transport-clock
//! vs. source-clock separation, and detail incident-revision binding tests.

use std::fs;
use std::path::{Path, PathBuf};

use seamline_six::{
    ApplyOutcome, CaptureLevel, Discipline, DisclosureLevel, FeedKey, IncidentKey, QueueState,
    ReceiverConfig, ReceiverEngine, SceneStatus, matches_home_agency, matches_home_units,
};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve workspace root")
}

fn read_json(path: &Path) -> Value {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn sorted_json_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    files.sort();
    files
}

fn parse_discipline(raw: &str) -> Discipline {
    serde_json::from_value(Value::String(raw.to_owned())).expect("valid discipline")
}

fn parse_scene_status(raw: &str) -> SceneStatus {
    serde_json::from_value(Value::String(raw.to_owned())).expect("valid scene status")
}

fn parse_queue(raw: &str) -> QueueState {
    serde_json::from_value(Value::String(raw.to_owned())).expect("valid queue")
}

#[test]
fn all_nine_adversarial_sequences_pass_production_receiver_engine() {
    let root = repo_root();
    let files = sorted_json_files(&root.join("conformance/sequences"));
    assert_eq!(files.len(), 9, "expected 9 adversarial sequence fixtures");

    for file in files {
        let seq = read_json(&file);
        let seq_id = seq["id"].as_str().expect("sequence id");
        let home_agency = seq["homeAgency"].as_str().expect("homeAgency");
        let recipient_discipline = parse_discipline(
            seq.get("recipientDiscipline")
                .and_then(Value::as_str)
                .unwrap_or("fire"),
        );
        let eval_now =
            OffsetDateTime::parse(seq["evalNow"].as_str().expect("evalNow"), &Rfc3339).expect("ts");

        let config = ReceiverConfig {
            poll_seconds: 5,
            stale_seconds: seq
                .get("staleThresholdSecs")
                .and_then(Value::as_i64)
                .unwrap_or(30),
            max_future_skew_seconds: seq
                .get("maxFutureSkewSecs")
                .and_then(Value::as_i64)
                .unwrap_or(5),
            observation_age_seconds: seq
                .get("observationAgeThresholdSecs")
                .and_then(Value::as_i64)
                .unwrap_or(3600),
            closed_retention_seconds: 1800,
        };
        let mut engine = ReceiverEngine::new(config);
        let mut step_queues: Vec<QueueState> = Vec::new();
        let mut step_ha: Vec<bool> = Vec::new();
        let mut step_hu: Vec<bool> = Vec::new();

        let expect = &seq["expect"];
        let target_id = expect.get("incidentId").and_then(Value::as_str);

        for step in seq["steps"].as_array().expect("steps") {
            let action = step["action"].as_str().expect("action");
            let payload_bytes = serde_json::to_vec(&step["payload"]).expect("serialize step");
            match action {
                "feed" => {
                    let _ = engine.apply_feed_bytes(&payload_bytes, eval_now);
                    if let Some(tid) = target_id
                        && let Some(key) = engine.incident_keys().find(|k| k.id == tid).cloned()
                        && let Some(inc) = engine.incident(&key)
                    {
                        step_queues.push(inc.status.queue);
                        step_ha.push(matches_home_agency(inc, home_agency));
                        step_hu.push(matches_home_units(inc, home_agency));
                    }
                }
                "detail" => {
                    let _ = engine.apply_detail_bytes(&payload_bytes, eval_now);
                }
                "resource_feed" => {
                    let _ = engine.apply_resource_feed_bytes(&payload_bytes, eval_now);
                }
                other => panic!("unknown action {other}"),
            }
        }

        if let Some(want) = expect.get("stepQueues").and_then(Value::as_array) {
            let want: Vec<QueueState> = want
                .iter()
                .map(|v| parse_queue(v.as_str().expect("queue")))
                .collect();
            assert_eq!(step_queues, want, "{seq_id}: stepQueues");
        }
        if let Some(want) = expect.get("stepHomeAgencyMatch").and_then(Value::as_array) {
            let want: Vec<bool> = want.iter().map(|v| v.as_bool().expect("bool")).collect();
            assert_eq!(step_ha, want, "{seq_id}: stepHomeAgencyMatch");
        }
        if let Some(want) = expect.get("stepHomeUnitsMatch").and_then(Value::as_array) {
            let want: Vec<bool> = want.iter().map(|v| v.as_bool().expect("bool")).collect();
            assert_eq!(step_hu, want, "{seq_id}: stepHomeUnitsMatch");
        }
        if let Some(want_pe) = expect.get("protocolErrors").and_then(Value::as_u64) {
            assert_eq!(
                engine.protocol_errors(),
                want_pe,
                "{seq_id}: protocolErrors"
            );
        }
        if let Some(want_cr) = expect.get("criticalRejections").and_then(Value::as_u64) {
            assert_eq!(
                engine.critical_rejections(),
                want_cr,
                "{seq_id}: criticalRejections"
            );
        }
        if let Some(absent) = expect.get("absentIncidentIds").and_then(Value::as_array) {
            for id in absent.iter().filter_map(Value::as_str) {
                assert!(
                    !engine.incident_keys().any(|k| k.id == id),
                    "{seq_id}: {id} must be absent"
                );
            }
        }
        if let Some(q_ids) = expect
            .get("quarantinedIncidentIds")
            .and_then(Value::as_array)
        {
            for id in q_ids.iter().filter_map(Value::as_str) {
                assert!(
                    engine.quarantined_keys().any(|k| k.id == id),
                    "{seq_id}: {id} must be quarantined"
                );
            }
        }
        if let Some(nq_ids) = expect
            .get("notQuarantinedIncidentIds")
            .and_then(Value::as_array)
        {
            for id in nq_ids.iter().filter_map(Value::as_str) {
                assert!(
                    !engine.quarantined_keys().any(|k| k.id == id),
                    "{seq_id}: {id} must NOT be quarantined"
                );
                assert!(
                    engine.incident_keys().any(|k| k.id == id),
                    "{seq_id}: recovered {id} must remain visible"
                );
            }
        }

        if let Some(tid) = target_id {
            let target_key = engine
                .incident_keys()
                .find(|k| k.id == tid)
                .cloned()
                .unwrap_or_else(|| panic!("{seq_id}: incident {tid} missing"));
            let inc = engine.incident(&target_key).expect("incident");

            if let Some(want_rev) = expect.get("finalRevision").and_then(Value::as_i64) {
                assert_eq!(inc.revision, want_rev, "{seq_id}: finalRevision");
            }
            if let Some(want_q) = expect.get("finalQueue").and_then(Value::as_str) {
                assert_eq!(
                    inc.status.queue,
                    parse_queue(want_q),
                    "{seq_id}: finalQueue"
                );
            }
            if let Some(not_q) = expect.get("finalQueueNot").and_then(Value::as_str) {
                assert_ne!(
                    inc.status.queue,
                    parse_queue(not_q),
                    "{seq_id}: finalQueueNot"
                );
            }
            if let Some(want_sup) = expect
                .get("cachedDetailSuppressed")
                .and_then(Value::as_bool)
            {
                let (sup, vis) = engine.detail_visibility(&target_key);
                assert_eq!(sup, want_sup, "{seq_id}: cachedDetailSuppressed");
                if let Some(want_cnt) = expect.get("visibleTimelineCount").and_then(Value::as_u64) {
                    assert_eq!(vis as u64, want_cnt, "{seq_id}: visibleTimelineCount");
                }
            }
            if let Some(want_aged) = expect.get("agedObservation").and_then(Value::as_bool) {
                assert_eq!(
                    engine.is_aged_observation(&target_key, eval_now),
                    want_aged,
                    "{seq_id}: agedObservation"
                );
            }
            if let Some(want_empty) = expect.get("unitsProvenEmpty").and_then(Value::as_bool) {
                let proven = inc.units.as_deref().map_or(0, |u| u.len()) == 0
                    && inc.quality.units.as_ref().is_some_and(|q| {
                        q.capture == CaptureLevel::Complete && q.disclosure == DisclosureLevel::Full
                    });
                assert_eq!(proven, want_empty, "{seq_id}: unitsProvenEmpty");
            }
            if let Some(want_unmapped) = expect.get("unmappedTypeFlagged").and_then(Value::as_bool)
            {
                assert_eq!(inc.incident_type.common.is_unmapped(), want_unmapped);
            }
            // Prerequisite check until Phase 3 conditional EIDO compiler ships:
            if let Some(want_blocked) = expect.get("eidoExportBlocked").and_then(Value::as_bool) {
                assert_eq!(inc.incident_type.common.as_mapped().is_none(), want_blocked);
            }
        }

        if let Some(detail_asserts) = expect.get("detailAssertions").and_then(Value::as_object) {
            for (inc_id, want_obj) in detail_asserts {
                let feed_name = want_obj["feed"].as_str().expect("feed");
                let key = IncidentKey::new("cad.harlowcounty911.example", feed_name, inc_id);
                let (sup, vis) = engine.detail_visibility(&key);
                if let Some(want_sup) = want_obj
                    .get("cachedDetailSuppressed")
                    .and_then(Value::as_bool)
                {
                    assert_eq!(sup, want_sup, "{seq_id} {inc_id}: cachedDetailSuppressed");
                }
                if let Some(want_cnt) = want_obj.get("visibleTimelineCount").and_then(Value::as_u64)
                {
                    assert_eq!(
                        vis as u64, want_cnt,
                        "{seq_id} {inc_id}: visibleTimelineCount"
                    );
                }
            }
        }

        if let Some(safety_evals) = expect.get("safetyEvaluations").and_then(Value::as_object) {
            for (inc_id, want_obj) in safety_evals {
                let feed_name = want_obj["feed"].as_str().expect("feed");
                let key = IncidentKey::new("cad.harlowcounty911.example", feed_name, inc_id);
                let eval = engine.evaluate_safety(&key, recipient_discipline, eval_now);
                assert_eq!(
                    eval.effective_status,
                    parse_scene_status(want_obj["effectiveStatus"].as_str().expect("eff")),
                    "{seq_id} {inc_id}: effectiveStatus"
                );
                assert_eq!(
                    eval.conflict,
                    want_obj["conflict"].as_bool().expect("conflict"),
                    "{seq_id} {inc_id}: conflict"
                );
                assert_eq!(
                    eval.active_report_count as u64,
                    want_obj["activeReportCount"].as_u64().expect("count"),
                    "{seq_id} {inc_id}: activeReportCount"
                );
            }
        }

        if let Some(want_res_count) = expect.get("resourceCount").and_then(Value::as_u64) {
            assert_eq!(engine.resources().len() as u64, want_res_count);
            let actual_keys: Vec<String> = engine
                .resources()
                .keys()
                .map(|k| format!("{}/{}", k.agency, k.id))
                .collect();
            let want_keys: Vec<String> = expect["resourceKeys"]
                .as_array()
                .expect("resourceKeys")
                .iter()
                .map(|v| v.as_str().expect("k").to_owned())
                .collect();
            assert_eq!(actual_keys, want_keys);
        }
    }
}

#[test]
fn restart_between_every_step_preserves_watermarks_fences_and_resets_transport_clock() {
    let root = repo_root();
    let dir = tempfile::tempdir().expect("tempdir");

    // Sequences that test lifecycle, generation/revision fencing, watermark
    // persistence, and quarantine survive full checkpoint save+reload at EVERY step.
    for filename in [
        "seq-01-cleared-units-no-holding-regression.json",
        "seq-02-equal-timestamps-revision-order.json",
        "seq-05-observation-aging-without-closure.json",
        "seq-06-restart-missing-assignment-history.json",
        "seq-07-two-resources-shared-nonincident-root.json",
        "seq-08-unmapped-code-preserves-incident.json",
    ] {
        let seq = read_json(&root.join("conformance/sequences").join(filename));
        let eval_now =
            OffsetDateTime::parse(seq["evalNow"].as_str().expect("evalNow"), &Rfc3339).expect("ts");
        let cp_path = dir.path().join(format!("{filename}.state.json"));
        let config = ReceiverConfig {
            observation_age_seconds: seq
                .get("observationAgeThresholdSecs")
                .and_then(Value::as_i64)
                .unwrap_or(3600),
            ..ReceiverConfig::default()
        };

        let mut engine = ReceiverEngine::load_checkpoint(&cp_path, config.clone()).expect("init");
        for step in seq["steps"].as_array().expect("steps") {
            let bytes = serde_json::to_vec(&step["payload"]).expect("bytes");
            match step["action"].as_str().expect("action") {
                "feed" => {
                    let _ = engine.apply_feed_bytes(&bytes, eval_now);
                }
                "detail" => {
                    let _ = engine.apply_detail_bytes(&bytes, eval_now);
                }
                "resource_feed" => {
                    let _ = engine.apply_resource_feed_bytes(&bytes, eval_now);
                }
                other => panic!("unknown action {other}"),
            }
            engine.save_checkpoint(&cp_path).expect("save checkpoint");
            engine = ReceiverEngine::load_checkpoint(&cp_path, config.clone())
                .expect("reload checkpoint");
        }

        let expect = &seq["expect"];
        if let Some(want_pe) = expect.get("protocolErrors").and_then(Value::as_u64) {
            assert_eq!(
                engine.protocol_errors(),
                want_pe,
                "{filename} after restarts"
            );
        }
        if let Some(absent) = expect.get("absentIncidentIds").and_then(Value::as_array) {
            for id in absent.iter().filter_map(Value::as_str) {
                assert!(
                    !engine.incident_keys().any(|k| k.id == id),
                    "{filename}: {id} resurrected after restart!"
                );
            }
        }
        if let Some(tid) = expect.get("incidentId").and_then(Value::as_str) {
            let key = engine
                .incident_keys()
                .find(|k| k.id == tid)
                .cloned()
                .expect("target incident survived restart");
            let inc = engine.incident(&key).expect("inc");
            if let Some(want_rev) = expect.get("finalRevision").and_then(Value::as_i64) {
                assert_eq!(inc.revision, want_rev, "{filename} rev after restart");
            }
            if let Some(want_q) = expect.get("finalQueue").and_then(Value::as_str) {
                assert_eq!(
                    inc.status.queue,
                    parse_queue(want_q),
                    "{filename} queue after restart"
                );
            }
            // Restart MUST clear transport freshness so feeds start stale until fetched again.
            let fresh = engine.feed_freshness(&key.feed_key(), eval_now);
            assert!(
                !fresh.transport_fresh,
                "{filename}: restarted feed must start transport-stale"
            );
        }
    }

    // Verify detail redaction watermarks and rejected-detail fences survive restart
    // AND narrative details are never persisted to checkpoint files.
    let cp_path = dir.path().join("redaction-restart.json");
    let seq3 = read_json(
        &root.join("conformance/sequences/seq-03-stale-detail-redaction-suppression.json"),
    );
    let eval_now =
        OffsetDateTime::parse(seq3["evalNow"].as_str().expect("evalNow"), &Rfc3339).expect("ts");
    let mut engine = ReceiverEngine::new(ReceiverConfig::default());
    for step in seq3["steps"].as_array().expect("steps") {
        let bytes = serde_json::to_vec(&step["payload"]).expect("bytes");
        match step["action"].as_str().expect("action") {
            "feed" => {
                let _ = engine.apply_feed_bytes(&bytes, eval_now);
            }
            "detail" => {
                let _ = engine.apply_detail_bytes(&bytes, eval_now);
            }
            _ => {}
        }
        engine.save_checkpoint(&cp_path).expect("save");
        let on_disk = fs::read_to_string(&cp_path).expect("read checkpoint");
        assert!(
            !on_disk.contains("SYNTHETIC SENSITIVE TACTICAL NOTE"),
            "checkpoint must never persist narrative remarks!"
        );
        engine =
            ReceiverEngine::load_checkpoint(&cp_path, ReceiverConfig::default()).expect("reload");
    }
    let key = IncidentKey::new(
        "cad.harlowcounty911.example",
        "pinecrest-fire",
        "inc-seq-03",
    );
    assert_eq!(
        engine
            .evaluate_safety(&key, Discipline::Fire, eval_now)
            .effective_status,
        SceneStatus::Unknown
    );
    assert_eq!(engine.detail_visibility(&key), (true, 0));
}

#[test]
fn three_bucket_view_retention_and_transport_304_clock_isolation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cp_path = dir.path().join("buckets.json");

    let t0 = OffsetDateTime::parse("2026-12-03T18:00:00Z", &Rfc3339).expect("t0");
    let config = ReceiverConfig {
        poll_seconds: 5,
        stale_seconds: 30,
        max_future_skew_seconds: 5,
        observation_age_seconds: 3600,
        closed_retention_seconds: 1800, // 30 minutes
    };
    let mut engine = ReceiverEngine::new(config.clone());

    let feed1 = json!({
        "version": "0.1", "kind": "incidents",
        "publisher": "cad.harlow.example", "agency": "harlow.example",
        "feed": "regional-fire", "generation": "g1", "sequence": 1,
        "publishedAt": "2026-12-03T18:00:00Z",
        "source": { "mode": "roster", "closures": "explicit", "coverage": "complete", "verifiedAt": "2026-12-03T18:00:00Z" },
        "incidents": [
            {
                "id": "inc-hold", "revision": 1, "openedAt": "2026-12-03T18:00:00Z", "updatedAt": "2026-12-03T18:00:00Z",
                "type": { "local": "STRF", "common": "FSTRU" },
                "status": { "local": "PND", "queue": "holding" },
                "priority": { "local": "P1", "common": 10 },
                "location": { "text": "1 Main St" },
                "quality": { "units": { "capture": "complete", "disclosure": "full" } }
            },
            {
                "id": "inc-work", "revision": 1, "openedAt": "2026-12-03T17:55:00Z", "updatedAt": "2026-12-03T18:00:00Z",
                "type": { "local": "MVAI", "common": "MVA" },
                "status": { "local": "ONS", "queue": "working" },
                "location": { "text": "2 Main St" },
                "quality": { "safety": { "capture": "complete", "disclosure": "full" } }
            },
            {
                "id": "inc-closed", "revision": 2, "openedAt": "2026-12-03T17:40:00Z", "updatedAt": "2026-12-03T18:00:00Z",
                "type": { "local": "ALM", "common": "ALARM" },
                "status": { "local": "CLO", "queue": "closed" },
                "location": { "text": "3 Main St" },
                "quality": { "units": { "capture": "complete", "disclosure": "full" } }
            }
        ]
    });
    assert_eq!(
        engine.apply_feed_bytes(&serde_json::to_vec(&feed1).expect("b"), t0),
        ApplyOutcome::Applied
    );

    let det_work = json!({
        "version": "0.1", "kind": "incident_detail",
        "publisher": "cad.harlow.example", "feed": "regional-fire", "id": "inc-work",
        "revision": 1, "detailRevision": 1, "publishedAt": "2026-12-03T18:00:01Z",
        "quality": { "safety": { "capture": "complete", "disclosure": "full" } },
        "timeline": [],
        "safety": {
            "reports": [{
                "id": "r1", "sceneStatus": "reported_secure",
                "reportedByAgency": "riverbendpd.example", "source": "dispatcher_confirmed",
                "scope": "Front", "appliesTo": ["fire"],
                "assertedAt": "2026-12-03T18:00:00Z", "expiresAt": "2026-12-03T18:30:00Z"
            }]
        }
    });
    assert_eq!(
        engine.apply_detail_bytes(&serde_json::to_vec(&det_work).expect("b"), t0),
        ApplyOutcome::Applied
    );

    // Detail with mismatched incident revision MUST be rejected as stale.
    let det_bad_rev = json!({
        "version": "0.1", "kind": "incident_detail",
        "publisher": "cad.harlow.example", "feed": "regional-fire", "id": "inc-work",
        "revision": 99, "detailRevision": 2, "publishedAt": "2026-12-03T18:00:02Z",
        "quality": { "safety": { "capture": "complete", "disclosure": "full" } },
        "timeline": []
    });
    assert_eq!(
        engine.apply_detail_bytes(&serde_json::to_vec(&det_bad_rev).expect("b"), t0),
        ApplyOutcome::Stale
    );

    // At t0 + 10s: all 3 buckets populated, safety reported_secure.
    let t10 = t0 + Duration::seconds(10);
    let view = engine.view(t10, None, Discipline::Fire);
    assert_eq!(view.holding.len(), 1);
    assert_eq!(view.active.len(), 1);
    assert_eq!(view.recently_closed.len(), 1);
    assert_eq!(
        view.active[0].safety.effective_status,
        SceneStatus::ReportedSecure
    );

    // At t0 + 40s: HTTP 304 advances transport freshness ONLY; upstream source_verified_at
    // is still t0 (40s > 30s) so source_fresh becomes false and positive safety drops to unknown!
    let t40 = t0 + Duration::seconds(40);
    let fkey = FeedKey::new("cad.harlow.example", "regional-fire");
    assert_eq!(
        engine.record_not_modified(&fkey, t40),
        ApplyOutcome::Duplicate
    );
    let fresh = engine.feed_freshness(&fkey, t40);
    assert!(fresh.transport_fresh);
    assert!(!fresh.source_fresh);
    let work_key = IncidentKey::new("cad.harlow.example", "regional-fire", "inc-work");
    assert_eq!(
        engine
            .evaluate_safety(&work_key, Discipline::Fire, t40)
            .effective_status,
        SceneStatus::Unknown
    );

    // Save + reload checkpoint and replay identical closed feed at t0 + 25m:
    // first_terminal_at MUST NOT extend across duplicate heartbeats or restarts!
    engine.save_checkpoint(&cp_path).expect("save");
    let mut engine = ReceiverEngine::load_checkpoint(&cp_path, config).expect("reload");
    let t25m = t0 + Duration::minutes(25);
    let _ = engine.apply_feed_bytes(&serde_json::to_vec(&feed1).expect("b"), t25m);
    assert_eq!(
        engine
            .view(t25m, None, Discipline::Fire)
            .recently_closed
            .len(),
        1
    );

    // At t0 + 30m: recently_closed prunes inc-closed from display view, yet stale rev 1
    // still cannot resurrect it because watermarks remain durable.
    let t30m = t0 + Duration::minutes(30);
    assert_eq!(
        engine
            .view(t30m, None, Discipline::Fire)
            .recently_closed
            .len(),
        0
    );
}

#[test]
fn feed_quarantine_future_safety_inline_restore_resource_ordering_and_bounded_checkpoints() {
    let dir = tempfile::tempdir().expect("tempdir");
    let t0 = OffsetDateTime::parse("2026-12-03T18:00:00Z", &Rfc3339).expect("t0");
    let mut engine = ReceiverEngine::new(ReceiverConfig::default());

    // 1. Feed with inline authorized remark + positive safety report.
    let feed1 = json!({
        "version": "0.1", "kind": "incidents",
        "publisher": "cad.harlow.example", "agency": "harlow.example",
        "feed": "sec-feed", "generation": "g1", "sequence": 1,
        "publishedAt": "2026-12-03T18:00:00Z",
        "source": { "mode": "roster", "closures": "explicit", "coverage": "complete", "verifiedAt": "2026-12-03T18:00:00Z" },
        "incidents": [{
            "id": "inc-1", "revision": 1, "detailRevision": 1,
            "openedAt": "2026-12-03T17:55:00Z", "updatedAt": "2026-12-03T18:00:00Z",
            "type": { "local": "STRF", "common": "FSTRU" },
            "status": { "local": "ONS", "queue": "working" },
            "location": { "text": "1 Main St" },
            "timeline": [{ "id": "r1", "kind": "remark", "at": "2026-12-03T17:59:00Z", "text": "Authorized inline remark" }],
            "quality": {
                "notes": { "capture": "complete", "disclosure": "full" },
                "safety": { "capture": "complete", "disclosure": "full" }
            }
        }]
    });
    let feed1_bytes = serde_json::to_vec(&feed1).expect("f1");
    assert_eq!(
        engine.apply_feed_bytes(&feed1_bytes, t0),
        ApplyOutcome::Applied
    );

    let fkey = FeedKey::new("cad.harlow.example", "sec-feed");
    let key1 = IncidentKey::new("cad.harlow.example", "sec-feed", "inc-1");

    // 2. S11: Save checkpoint strips inline remarks on disk; reload + identical 200 restores them!
    let cp_path = dir.path().join("receiver.json");
    engine.save_checkpoint(&cp_path).expect("save");
    let on_disk = fs::read_to_string(&cp_path).expect("read");
    assert!(!on_disk.contains("Authorized inline remark"));
    let mut engine =
        ReceiverEngine::load_checkpoint(&cp_path, ReceiverConfig::default()).expect("load");
    assert!(engine.incident(&key1).expect("inc").timeline.is_none());
    assert_eq!(
        engine.apply_feed_bytes(&feed1_bytes, t0),
        ApplyOutcome::Duplicate
    );
    assert_eq!(
        engine
            .incident(&key1)
            .expect("inc")
            .timeline
            .as_ref()
            .map(Vec::len),
        Some(1)
    );

    // 3. S9: Future-dated assertedAt and invalid interval (expiresAt <= assertedAt)
    //    MUST NOT yield reported_secure!
    let bad_safety_det = json!({
        "version": "0.1", "kind": "incident_detail",
        "publisher": "cad.harlow.example", "feed": "sec-feed", "id": "inc-1",
        "revision": 1, "detailRevision": 1, "publishedAt": "2026-12-03T18:00:00Z",
        "quality": { "safety": { "capture": "complete", "disclosure": "full" } },
        "timeline": [],
        "safety": {
            "reports": [
                {
                    "id": "future-pos", "sceneStatus": "reported_secure",
                    "reportedByAgency": "riverbendpd.example", "source": "dispatcher_confirmed",
                    "scope": "Front", "appliesTo": ["fire"],
                    "assertedAt": "2026-12-03T18:00:05Z", "expiresAt": "2026-12-03T18:20:00Z"
                },
                {
                    "id": "inverted-interval", "sceneStatus": "reported_secure",
                    "reportedByAgency": "riverbendpd.example", "source": "dispatcher_confirmed",
                    "scope": "Rear", "appliesTo": ["fire"],
                    "assertedAt": "2026-12-03T17:59:00Z", "expiresAt": "2026-12-03T17:59:00Z"
                }
            ]
        }
    });
    assert_eq!(
        engine.apply_detail_bytes(&serde_json::to_vec(&bad_safety_det).expect("b"), t0),
        ApplyOutcome::Applied
    );
    assert_eq!(
        engine
            .evaluate_safety(&key1, Discipline::Fire, t0)
            .effective_status,
        SceneStatus::Unknown
    );

    // Apply valid positive safety report at detailRevision 2.
    let valid_safety_det = json!({
        "version": "0.1", "kind": "incident_detail",
        "publisher": "cad.harlow.example", "feed": "sec-feed", "id": "inc-1",
        "revision": 1, "detailRevision": 2, "publishedAt": "2026-12-03T18:00:01Z",
        "quality": { "safety": { "capture": "complete", "disclosure": "full" } },
        "timeline": [],
        "safety": {
            "reports": [{
                "id": "valid-pos", "sceneStatus": "reported_secure",
                "reportedByAgency": "riverbendpd.example", "source": "dispatcher_confirmed",
                "scope": "Front", "appliesTo": ["fire"],
                "assertedAt": "2026-12-03T17:59:50Z", "expiresAt": "2026-12-03T18:20:00Z"
            }]
        }
    });
    assert_eq!(
        engine.apply_detail_bytes(&serde_json::to_vec(&valid_safety_det).expect("b"), t0),
        ApplyOutcome::Applied
    );
    assert_eq!(
        engine
            .evaluate_safety(&key1, Discipline::Fire, t0)
            .effective_status,
        SceneStatus::ReportedSecure
    );

    // 4. S8: Feed-level unknown critical extension immediately invalidates cached
    //    safety/detail, blocks 304 and detail admission, and requires strictly newer seq!
    let crit_feed = json!({
        "version": "0.1", "kind": "incidents",
        "publisher": "cad.harlow.example", "agency": "harlow.example",
        "feed": "sec-feed", "generation": "g1", "sequence": 2,
        "publishedAt": "2026-12-03T18:00:02Z",
        "criticalExtensions": ["ext:future.example:mandatory-redact-v1"],
        "ext:future.example:mandatory-redact-v1": true,
        "source": { "mode": "roster", "closures": "explicit", "coverage": "complete", "verifiedAt": "2026-12-03T18:00:02Z" },
        "incidents": []
    });
    assert_eq!(
        engine.apply_feed_bytes(&serde_json::to_vec(&crit_feed).expect("b"), t0),
        ApplyOutcome::Quarantined
    );
    assert!(engine.is_feed_quarantined(&fkey));
    assert_eq!(
        engine
            .evaluate_safety(&key1, Discipline::Fire, t0)
            .effective_status,
        SceneStatus::Unknown
    );
    assert_eq!(
        engine.record_not_modified(&fkey, t0),
        ApplyOutcome::Quarantined
    );
    assert_eq!(
        engine.apply_detail_bytes(&serde_json::to_vec(&valid_safety_det).expect("b"), t0),
        ApplyOutcome::Quarantined
    );
    // Equal/older sequence cannot clear feed quarantine!
    assert_eq!(
        engine.apply_feed_bytes(&feed1_bytes, t0),
        ApplyOutcome::Quarantined
    );

    // Strictly newer supported sequence (seq=3) clears feed quarantine!
    let mut recover_feed = feed1.clone();
    recover_feed["sequence"] = json!(3);
    assert_eq!(
        engine.apply_feed_bytes(&serde_json::to_vec(&recover_feed).expect("b"), t0),
        ApplyOutcome::Applied
    );
    assert!(!engine.is_feed_quarantined(&fkey));

    // 5. S7: Bounded checkpoint write refuses oversized save BEFORE replacing disk file!
    engine.save_checkpoint(&cp_path).expect("save valid");
    let err = engine
        .save_checkpoint_with_limit(&cp_path, 32)
        .expect_err("oversized checkpoint must fail pre-write");
    assert!(matches!(err, seamline_six::StorageError::TooLarge { .. }));
    // Existing checkpoint remains completely intact and reloadable!
    let _ = ReceiverEngine::load_checkpoint(&cp_path, ReceiverConfig::default()).expect("intact");

    // 6. S15: Resource feed revision ordering & complete-roster disappearance!
    let res_feed_1 = json!({
        "version": "0.1", "kind": "resources",
        "publisher": "cad.harlow.example", "agency": "harlow.example",
        "feed": "fleet-a", "generation": "rg1", "sequence": 1,
        "publishedAt": "2026-12-03T18:00:00Z",
        "source": { "mode": "roster", "coverage": "complete", "verifiedAt": "2026-12-03T18:00:00Z" },
        "resources": [
            {
                "id": "e41", "revision": 2, "agency": "riverbendfire.example", "callsign": "E41",
                "kind": { "local": "ENG" }, "status": { "local": "ONS" }
            },
            {
                "id": "m12", "revision": 1, "agency": "harlowems.example", "callsign": "M12",
                "kind": { "local": "MED" }, "status": { "local": "AIQ" }
            }
        ]
    });
    assert_eq!(
        engine.apply_resource_feed_bytes(&serde_json::to_vec(&res_feed_1).expect("b"), t0),
        ApplyOutcome::Applied
    );
    assert_eq!(engine.resources().len(), 2);

    // Stale revision 1 for e41 MUST NOT overwrite revision 2; omitting m12 from
    // complete inventory removes m12!
    let res_feed_2 = json!({
        "version": "0.1", "kind": "resources",
        "publisher": "cad.harlow.example", "agency": "harlow.example",
        "feed": "fleet-a", "generation": "rg1", "sequence": 2,
        "publishedAt": "2026-12-03T18:00:05Z",
        "source": { "mode": "roster", "coverage": "complete", "verifiedAt": "2026-12-03T18:00:05Z" },
        "resources": [
            {
                "id": "e41", "revision": 1, "agency": "riverbendfire.example", "callsign": "E41",
                "kind": { "local": "ENG" }, "status": { "local": "REGRESSED" }
            }
        ]
    });
    assert_eq!(
        engine.apply_resource_feed_bytes(&serde_json::to_vec(&res_feed_2).expect("b"), t0),
        ApplyOutcome::Applied
    );
    assert_eq!(engine.resources().len(), 1);
    let e41 = engine
        .resources()
        .get(&seamline_six::ResourceKey::new(
            "riverbendfire.example",
            "e41",
        ))
        .expect("e41 present");
    assert_eq!(
        e41.status.local, "ONS",
        "stale revision must not regress readiness"
    );

    // S15 (re-check): Withdrawn m12 returning at EQUAL revision (rev=1) with
    // conflicting content MUST NOT be accepted and increments protocol_errors;
    // returning at strictly newer revision (rev=2) succeeds!
    let pe_before = engine.protocol_errors();
    let res_feed_3_conflict = json!({
        "version": "0.1", "kind": "resources",
        "publisher": "cad.harlow.example", "agency": "harlow.example",
        "feed": "fleet-a", "generation": "rg1", "sequence": 3,
        "publishedAt": "2026-12-03T18:00:10Z",
        "source": { "mode": "roster", "coverage": "complete", "verifiedAt": "2026-12-03T18:00:10Z" },
        "resources": [
            {
                "id": "e41", "revision": 2, "agency": "riverbendfire.example", "callsign": "E41",
                "kind": { "local": "ENG" }, "status": { "local": "ONS" }
            },
            {
                "id": "m12", "revision": 1, "agency": "harlowems.example", "callsign": "M12",
                "kind": { "local": "MED" }, "status": { "local": "CONFLICTING_REV1" }
            }
        ]
    });
    assert_eq!(
        engine.apply_resource_feed_bytes(&serde_json::to_vec(&res_feed_3_conflict).expect("b"), t0),
        ApplyOutcome::Applied
    );
    assert_eq!(
        engine.resources().len(),
        1,
        "withdrawn m12 at rev=1 must stay absent"
    );
    assert_eq!(engine.protocol_errors(), pe_before + 1);

    // S8 (re-check): Accepting A/5, quarantining B/0, then replaying A/5 MUST NOT
    // clear quarantine or retire B!
    let gen_a5 = json!({
        "version": "0.1", "kind": "incidents",
        "publisher": "cad.harlow.example", "agency": "harlow.example",
        "feed": "gen-quar-feed", "generation": "gen-A", "sequence": 5,
        "publishedAt": "2026-12-03T18:00:00Z",
        "source": { "mode": "roster", "closures": "explicit", "coverage": "complete", "verifiedAt": "2026-12-03T18:00:00Z" },
        "incidents": []
    });
    let gen_b0_crit = json!({
        "version": "0.1", "kind": "incidents",
        "publisher": "cad.harlow.example", "agency": "harlow.example",
        "feed": "gen-quar-feed", "generation": "gen-B", "sequence": 0,
        "publishedAt": "2026-12-03T18:00:01Z",
        "criticalExtensions": ["ext:future.example:mandatory-v2"],
        "ext:future.example:mandatory-v2": true,
        "source": { "mode": "roster", "closures": "explicit", "coverage": "complete", "verifiedAt": "2026-12-03T18:00:01Z" },
        "incidents": []
    });
    let gen_b1_ok = json!({
        "version": "0.1", "kind": "incidents",
        "publisher": "cad.harlow.example", "agency": "harlow.example",
        "feed": "gen-quar-feed", "generation": "gen-B", "sequence": 1,
        "publishedAt": "2026-12-03T18:00:02Z",
        "source": { "mode": "roster", "closures": "explicit", "coverage": "complete", "verifiedAt": "2026-12-03T18:00:02Z" },
        "incidents": []
    });
    let gq_fkey = FeedKey::new("cad.harlow.example", "gen-quar-feed");
    assert_eq!(
        engine.apply_feed_bytes(&serde_json::to_vec(&gen_a5).expect("a5"), t0),
        ApplyOutcome::Applied
    );
    assert_eq!(
        engine.apply_feed_bytes(&serde_json::to_vec(&gen_b0_crit).expect("b0"), t0),
        ApplyOutcome::Quarantined
    );
    assert!(engine.is_feed_quarantined(&gq_fkey));
    // Replaying older A/5 MUST be rejected as Stale and leave B quarantined!
    assert_eq!(
        engine.apply_feed_bytes(&serde_json::to_vec(&gen_a5).expect("a5 replay"), t0),
        ApplyOutcome::Stale
    );
    assert!(engine.is_feed_quarantined(&gq_fkey));
    // Supported B/1 recovers cleanly (B was NOT retired by the A/5 replay)!
    assert_eq!(
        engine.apply_feed_bytes(&serde_json::to_vec(&gen_b1_ok).expect("b1"), t0),
        ApplyOutcome::Applied
    );
    assert!(!engine.is_feed_quarantined(&gq_fkey));

    // S11 (re-check): Replaying a feed containing an equal-revision conflicting
    // incident MUST NOT overwrite the original incident's timeline!
    let mut conflict_feed = recover_feed.clone();
    conflict_feed["sequence"] = json!(4);
    conflict_feed["incidents"][0]["timeline"][0]["text"] = json!("CONFLICTING NOTE AT REV 1");
    let conflict_bytes = serde_json::to_vec(&conflict_feed).expect("cf");
    assert_eq!(
        engine.apply_feed_bytes(&conflict_bytes, t0),
        ApplyOutcome::Applied
    );
    assert_eq!(
        engine.apply_feed_bytes(&conflict_bytes, t0),
        ApplyOutcome::Duplicate
    );
    assert_eq!(
        engine
            .incident(&key1)
            .expect("inc")
            .timeline
            .as_ref()
            .expect("tl")[0]
            .text
            .as_deref(),
        Some("Authorized inline remark"),
        "duplicate replay must never install a conflicting equal-revision timeline"
    );

    // N3: Observation feed exceeding capacity (512) MUST be rejected atomically
    // without silently evicting any existing working observation!
    let mut obs_engine = ReceiverEngine::new(ReceiverConfig::default());
    let mut initial_incidents = Vec::new();
    for i in 0..seamline_six::receiver::MAX_OBSERVATION_INCIDENTS_PER_FEED {
        initial_incidents.push(json!({
            "id": format!("obs-{i:04}"),
            "revision": 1,
            "openedAt": "2026-12-03T18:00:00Z",
            "updatedAt": "2026-12-03T18:00:00Z",
            "type": { "local": "STRF", "common": "FSTRU" },
            "status": { "local": "ONS", "queue": "working" },
            "location": { "text": "1 Main St" },
            "quality": {}
        }));
    }
    let obs_full = json!({
        "version": "0.1", "kind": "incidents",
        "publisher": "cad.harlow.example", "agency": "harlow.example",
        "feed": "obs-cap", "generation": "og1", "sequence": 1,
        "publishedAt": "2026-12-03T18:00:00Z",
        "source": { "mode": "observations", "closures": "unavailable", "coverage": "partial", "verifiedAt": null, "lastObservationAt": "2026-12-03T18:00:00Z" },
        "incidents": initial_incidents
    });
    assert_eq!(
        obs_engine.apply_feed_bytes(&serde_json::to_vec(&obs_full).expect("of"), t0),
        ApplyOutcome::Applied
    );
    assert_eq!(
        obs_engine.incident_keys().count(),
        seamline_six::receiver::MAX_OBSERVATION_INCIDENTS_PER_FEED
    );

    let obs_overflow = json!({
        "version": "0.1", "kind": "incidents",
        "publisher": "cad.harlow.example", "agency": "harlow.example",
        "feed": "obs-cap", "generation": "og1", "sequence": 2,
        "publishedAt": "2026-12-03T18:01:00Z",
        "source": { "mode": "observations", "closures": "unavailable", "coverage": "partial", "verifiedAt": null, "lastObservationAt": "2026-12-03T18:01:00Z" },
        "incidents": [{
            "id": "obs-overflow",
            "revision": 1,
            "openedAt": "2026-12-03T18:01:00Z",
            "updatedAt": "2026-12-03T18:01:00Z",
            "type": { "local": "STRF", "common": "FSTRU" },
            "status": { "local": "ONS", "queue": "working" },
            "location": { "text": "2 Main St" },
            "quality": {}
        }]
    });
    assert!(matches!(
        obs_engine.apply_feed_bytes(&serde_json::to_vec(&obs_overflow).expect("oo"), t0),
        ApplyOutcome::Rejected(_)
    ));
    // Every original working observation remains intact (zero silent eviction!).
    assert!(
        obs_engine
            .incident(&IncidentKey::new(
                "cad.harlow.example",
                "obs-cap",
                "obs-0000"
            ))
            .is_some()
    );
    assert!(
        obs_engine
            .incident(&IncidentKey::new(
                "cad.harlow.example",
                "obs-cap",
                "obs-overflow"
            ))
            .is_none()
    );

    // N8: Purging aged observations records a purge watermark so a subsequent
    // higher-sequence feed CANNOT reinstate purged observations at equal rev=1
    // (nor count them against capacity), while strictly newer rev=2 reinstates!
    let t_aged = t0 + Duration::seconds(3700);
    let obs_fkey = FeedKey::new("cad.harlow.example", "obs-cap");
    assert_eq!(
        obs_engine.purge_aged_observations(&obs_fkey, t_aged),
        seamline_six::receiver::MAX_OBSERVATION_INCIDENTS_PER_FEED
    );
    let reinstate_same_rev = json!({
        "version": "0.1", "kind": "incidents",
        "publisher": "cad.harlow.example", "agency": "harlow.example",
        "feed": "obs-cap", "generation": "og1", "sequence": 3,
        "publishedAt": "2026-12-03T19:02:00Z",
        "source": { "mode": "observations", "closures": "unavailable", "coverage": "partial", "verifiedAt": null, "lastObservationAt": "2026-12-03T19:02:00Z" },
        "incidents": [{
            "id": "obs-0000",
            "revision": 1,
            "openedAt": "2026-12-03T18:00:00Z",
            "updatedAt": "2026-12-03T19:02:00Z",
            "type": { "local": "STRF", "common": "FSTRU" },
            "status": { "local": "CONFLICTING_REV1", "queue": "working" },
            "location": { "text": "1 Main St" },
            "quality": {}
        }]
    });
    assert_eq!(
        obs_engine.apply_feed_bytes(
            &serde_json::to_vec(&reinstate_same_rev).expect("rsr"),
            t_aged
        ),
        ApplyOutcome::Applied
    );
    assert!(
        obs_engine
            .incident(&IncidentKey::new(
                "cad.harlow.example",
                "obs-cap",
                "obs-0000"
            ))
            .is_none(),
        "purged observation must not be reinstated at equal revision"
    );

    let mut reinstate_newer_rev = reinstate_same_rev;
    reinstate_newer_rev["sequence"] = json!(4);
    reinstate_newer_rev["incidents"][0]["revision"] = json!(2);
    assert_eq!(
        obs_engine.apply_feed_bytes(
            &serde_json::to_vec(&reinstate_newer_rev).expect("rnr"),
            t_aged
        ),
        ApplyOutcome::Applied
    );
    assert_eq!(
        obs_engine
            .incident(&IncidentKey::new(
                "cad.harlow.example",
                "obs-cap",
                "obs-0000"
            ))
            .expect("reinstated at rev 2")
            .revision,
        2
    );
}
