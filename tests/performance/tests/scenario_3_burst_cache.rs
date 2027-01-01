mod common;

use common::numbered_items;
use sparkflow_core_search::SearchEngine;

#[test]
fn burst_queries_keep_sequences_monotonic_and_cache_bounded() {
    let engine = SearchEngine::new(numbered_items(1_024, "burst"), 16);
    let mut sequences = Vec::with_capacity(400);
    for request in 0..400 {
        let query = format!("burst workflow {:05}", (request * 37) % 1_024);
        sequences.push(engine.query(&query, 5).sequence);
        engine.cache_file_candidates(
            format!("key-{request}"),
            numbered_items(2, &format!("cached-{request}")),
        );
    }
    assert!(sequences.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(engine.cached_file_candidates("key-0").is_none());
    for request in 384..400 {
        assert!(
            engine
                .cached_file_candidates(&format!("key-{request}"))
                .is_some()
        );
    }
}
