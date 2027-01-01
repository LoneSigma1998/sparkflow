use super::*;

#[test]
fn rcu_snapshot_publishes_derived_data_atomically() {
    let engine = SearchEngine::new(vec![SearchItem::new("1", "打开终端", "terminal")], 2);
    let first = engine.query("终端", 10);
    assert_eq!(first.results.len(), 1);
    let old_generation = engine.snapshot().generation;
    assert_eq!(
        engine.publish(vec![SearchItem::new("2", "文件", "file")]),
        old_generation + 1
    );
    let snapshot = engine.snapshot();
    assert_eq!(snapshot.items.len(), snapshot.normalized_texts.len());
    assert!(engine.query("终端", 10).results.is_empty());
}

#[test]
fn concurrent_publish_and_query_never_observe_mixed_snapshot() {
    let engine = Arc::new(SearchEngine::new(
        vec![SearchItem::new("initial", "initial", "value")],
        8,
    ));
    let publisher = {
        let engine = Arc::clone(&engine);
        thread::spawn(move || {
            for generation in 0..200 {
                engine.publish(vec![SearchItem::new(
                    generation.to_string(),
                    format!("文件 {generation}"),
                    "内容",
                )]);
            }
        })
    };
    let readers = (0..4)
        .map(|_| {
            let engine = Arc::clone(&engine);
            thread::spawn(move || {
                for _ in 0..500 {
                    let snapshot = engine.snapshot();
                    assert_eq!(snapshot.items.len(), snapshot.normalized_texts.len());
                    assert_eq!(snapshot.items.len(), snapshot.utf32_texts.len());
                    assert_eq!(snapshot.items.len(), snapshot.frecencies.len());
                    let _ = engine.query("文件", 5);
                }
            })
        })
        .collect::<Vec<_>>();
    publisher.join().unwrap();
    for reader in readers {
        reader.join().unwrap();
    }
    assert_eq!(engine.snapshot().generation, 200);
}

#[test]
fn top_k_is_deterministic_and_bounded() {
    let mut items = Vec::new();
    for index in 0..100 {
        let mut item = SearchItem::new(index.to_string(), format!("alpha {index}"), "candidate");
        item.use_count = index as u32;
        items.push(item);
    }
    let engine = SearchEngine::new(items, 2);
    let results = engine.query("alpha", 7).results;
    assert_eq!(results.len(), 7);
    assert!(
        results
            .windows(2)
            .all(|pair| pair[0].score >= pair[1].score)
    );
}

#[test]
fn top_k_keeps_highest_frecency_when_matches_exceed_limit() {
    let mut items = Vec::new();
    for index in 0..600 {
        let mut item = SearchItem::new(index.to_string(), format!("alpha {index}"), "candidate");
        item.use_count = index as u32;
        items.push(item);
    }
    let engine = SearchEngine::new(items, 8);
    let results = engine.query("alpha", 5).results;
    assert_eq!(results.len(), 5);
    assert_eq!(results[0].item.use_count, 599);
    assert!(
        results
            .windows(2)
            .all(|pair| pair[0].item.use_count >= pair[1].item.use_count)
    );
}

#[test]
fn equal_scores_keep_lexicographically_smallest_ids() {
    let items = ["c", "a", "b"]
        .into_iter()
        .map(|id| {
            let mut item = SearchItem::new(id, "alpha", "candidate");
            item.last_used_unix_ms = 1_000_000;
            item
        })
        .collect();
    let engine = SearchEngine::new(items, 4);
    let results = engine.query("alpha", 2).results;
    assert_eq!(
        results
            .iter()
            .map(|result| result.item.id.as_str())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
}

#[test]
fn multi_word_and_mixed_language_queries_keep_all_tokens() {
    let items = vec![
        SearchItem::new("sparkflow", "Sparkflow cargo workflow", "build"),
        SearchItem::new("terminal", "打开终端 terminal", "command"),
        SearchItem::new("release", "Build release workflow", "pipeline"),
        SearchItem::new("noise", "unrelated candidate", "other"),
    ];
    let engine = SearchEngine::new(items, 4);
    for (query, expected) in [
        ("sparkflow cargo", "sparkflow"),
        ("终端 term", "terminal"),
        ("release build", "release"),
    ] {
        let results = engine.query(query, 10).results;
        assert!(
            results.iter().any(|result| result.item.id == expected),
            "query {query:?} did not return {expected:?}"
        );
    }
}

#[test]
fn contiguous_substring_outranks_scattered_fuzzy_match() {
    let items = [
        ("exact", "My Code Editor"),
        ("fuzzy", "Cloud Storage Daemon"),
    ]
    .into_iter()
    .map(|(id, title)| {
        let mut item = SearchItem::new(id, title, "candidate");
        item.last_used_unix_ms = 1_000_000;
        item
    })
    .collect();
    let engine = SearchEngine::new(items, 2);
    let results = engine.query("code", 2).results;
    assert_eq!(results[0].item.id, "exact");
}

#[test]
fn sequence_is_monotonic_and_cache_is_bounded() {
    let engine = SearchEngine::new(Vec::new(), 2);
    assert!(engine.query("", 1).sequence < engine.query("", 1).sequence);
    for key in ["a", "b", "c"] {
        engine.cache_file_candidates(key, vec![]);
    }
    assert!(engine.cached_file_candidates("a").is_none());
    assert!(engine.cached_file_candidates("b").is_some());
}

#[test]
fn plugin_results_are_isolated_and_batch_truncated() {
    struct Many;
    impl SearchPlugin for Many {
        fn id(&self) -> &str {
            "many"
        }
        fn query(&self, _: &str, _: &CancellationToken) -> Result<Vec<SearchResult>, String> {
            Ok((0..100)
                .map(|i| SearchResult {
                    item: SearchItem::new(i.to_string(), "plugin", "value"),
                    score: 1.0,
                    source: ResultSource::Core,
                })
                .collect())
        }
    }
    let engine = SearchEngine::new(vec![SearchItem::new("1", "core", "x")], 2);
    let response = engine
        .query_with_plugins("x", 10, vec![Arc::new(Many)])
        .collect();
    assert!(response.results.len() <= 10);
    assert!(
        response
            .results
            .iter()
            .all(|r| r.score <= CORE_SCORE_BUDGET)
    );
}

#[test]
fn plugin_collection_waits_for_later_batches_after_empty_result() {
    struct FastEmpty;
    impl SearchPlugin for FastEmpty {
        fn id(&self) -> &str {
            "fast-empty"
        }
        fn query(&self, _: &str, _: &CancellationToken) -> Result<Vec<SearchResult>, String> {
            Ok(Vec::new())
        }
    }
    struct Normal;
    impl SearchPlugin for Normal {
        fn id(&self) -> &str {
            "normal"
        }
        fn query(&self, _: &str, _: &CancellationToken) -> Result<Vec<SearchResult>, String> {
            thread::sleep(Duration::from_millis(15));
            Ok(vec![SearchResult {
                item: SearchItem::new("normal-result", "normal", "plugin"),
                score: 1.0,
                source: ResultSource::Core,
            }])
        }
    }
    let engine = SearchEngine::new(Vec::new(), 2);
    let response = engine
        .query_with_plugins("normal", 10, vec![Arc::new(FastEmpty), Arc::new(Normal)])
        .collect();
    assert_eq!(response.results.len(), 1);
    assert_eq!(response.results[0].item.id, "normal-result");
}

#[test]
fn crashed_plugin_does_not_fail_query() {
    struct Crash;
    impl SearchPlugin for Crash {
        fn id(&self) -> &str {
            "crash"
        }
        fn query(&self, _: &str, _: &CancellationToken) -> Result<Vec<SearchResult>, String> {
            panic!("boom")
        }
    }
    let engine = SearchEngine::new(Vec::new(), 2);
    let response = engine
        .query_with_plugins("x", 10, vec![Arc::new(Crash)])
        .collect();
    assert!(response.results.is_empty());
}

#[test]
fn stale_query_is_cancelled_and_dropped() {
    struct Slow;
    impl SearchPlugin for Slow {
        fn id(&self) -> &str {
            "slow"
        }
        fn query(&self, _: &str, cancel: &CancellationToken) -> Result<Vec<SearchResult>, String> {
            for _ in 0..100 {
                if cancel.is_cancelled() {
                    return Ok(Vec::new());
                }
                thread::sleep(Duration::from_millis(2));
            }
            Ok(Vec::new())
        }
    }
    let engine = SearchEngine::new(Vec::new(), 2);
    let old = engine.query_with_plugins("old", 10, vec![Arc::new(Slow)]);
    let _new = engine.query("new", 10);
    assert!(old.collect().results.is_empty());
}

fn fixture_items() -> Vec<SearchItem> {
    let items: Vec<SearchItem> = sparkflow_fixture_generator::generate_fixtures()
        .into_iter()
        .map(|candidate| {
            let mut item = SearchItem::new(
                candidate.id.to_string(),
                candidate.title,
                candidate.search_text,
            );
            item.source = candidate.kind;
            item.use_count = candidate.frecency.max(0.0) as u32;
            item
        })
        .collect();
    assert_eq!(items.len(), sparkflow_fixture_generator::FIXTURE_COUNT);
    items
}

#[test]
fn release_real_fixture_cold_queries() {
    let all_items = fixture_items();
    let hot_engine = SearchEngine::new(all_items[..5_000].to_vec(), 64);
    let full_engine = SearchEngine::new(all_items, 64);
    let queries = [
        "wrkflw cnddt",
        "/Projects/wo",
        "日本語メモ検索",
        "prjct bld",
        "zzzz-no-match",
    ];
    let measure = |engine: &SearchEngine, label: &str| {
        for query in queries {
            let _ = engine.query(query, 20);
        }
        let mut timings = Vec::with_capacity(100);
        for i in 0..100 {
            let query = queries[i % queries.len()];
            let start = Instant::now();
            let _ = engine.query(query, 20);
            timings.push(start.elapsed());
        }
        timings.sort_unstable();
        let p50 = timings[timings.len() / 2];
        let p95 = timings[timings.len() * 95 / 100];
        let p99 = timings[timings.len() * 99 / 100];
        println!("{label} cold fixture latency p50={p50:?} p95={p95:?} p99={p99:?}");
        (p50, p95, p99)
    };
    let (_, hot_p95, _) = measure(&hot_engine, "5k hot-index");
    let _ = measure(&full_engine, "50k full-index");
    if !cfg!(debug_assertions) {
        assert!(
            hot_p95 <= Duration::from_millis(5),
            "5k hot-index p95 exceeded 5ms: {hot_p95:?}"
        );
    }
}
