use sparkflow_core_audit::AuditLog;
use sparkflow_core_search::{SearchEngine, SearchItem};
use std::sync::Arc;

#[test]
fn repeated_snapshot_query_and_audit_cycles_remain_bounded() {
    let engine = SearchEngine::new(Vec::new(), 8);
    let audit = Arc::new(AuditLog::open_in_memory().expect("audit log"));
    for round in 0..30 {
        let items = (0..256)
            .map(|index| {
                SearchItem::new(format!("{round}-{index}"), format!("round {round}"), "soak")
            })
            .collect::<Vec<_>>();
        engine.publish(items);
        assert_eq!(engine.snapshot().items.len(), 256);
        let response = engine.query("soak", 10);
        assert_eq!(response.results.len(), 10);
        engine.cache_file_candidates(
            format!("round-{round}"),
            vec![SearchItem::new(format!("cache-{round}"), "cache", "soak")],
        );
        audit
            .append_at("perf.soak", &serde_json::json!({"round": round}), round)
            .expect("audit append");
    }
    assert!(engine.cached_file_candidates("round-0").is_none());
    assert!(engine.cached_file_candidates("round-29").is_some());
    assert!(audit.verify_chain().is_ok());
}
