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

fn uniform_item(id: &str, title: &str, content: &str) -> SearchItem {
    let mut item = SearchItem::new(id, title, content);
    item.last_used_unix_ms = 1_000_000;
    item.use_count = 0;
    item
}

#[test]
fn acronym_extraction_covers_word_boundaries_and_camel_case() {
    let cases = [
        ("Visual Studio Code", "vsc", "vsc"),
        ("Activity Monitor", "am", "am"),
        ("System Settings", "ss", "ss"),
        ("Sparkflow Studio", "ss", "ss"),
        ("GitHub Desktop", "gd", "ghd"),
        ("XMLHttpRequest", "x", "xhr"),
        ("1Password", "1", "1p"),
        ("iTerm2", "i", "it"),
    ];
    let mut word = String::new();
    let mut camel = String::new();
    for (title, expected_word, expected_camel) in cases {
        acronym::extract_acronyms_into(title, &mut word, &mut camel);
        assert_eq!(word, expected_word, "word acronym mismatch for {title:?}");
        assert_eq!(
            camel, expected_camel,
            "camel acronym mismatch for {title:?}"
        );
    }
}

#[test]
fn five_tier_ranking_hierarchy_is_strict_for_vsc_and_am() {
    let vsc_items = vec![
        uniform_item("fuzzy", "Version Control", "git tool"),
        uniform_item("content", "Editor", "vsc workspace"),
        uniform_item("title-sub", "My vsc Helper", "utility"),
        uniform_item("acronym-prefix", "Visual Studio Code Insiders", "ide"),
        uniform_item("acronym-exact", "Visual Studio Code", "ide"),
        uniform_item("prefix", "VSCode", "ide"),
        uniform_item("exact", "VSC", "cli"),
    ];
    let engine = SearchEngine::new(vsc_items, 8);
    let results = engine.query("vsc", 10).results;
    let ids: Vec<&str> = results.iter().map(|r| r.item.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "exact",
            "prefix",
            "acronym-exact",
            "acronym-prefix",
            "title-sub",
            "content",
            "fuzzy",
        ]
    );
    assert!(
        results
            .iter()
            .all(|r| r.score > 0.0 && r.score <= CORE_SCORE_BUDGET)
    );
    assert!(results.windows(2).all(|pair| pair[0].score > pair[1].score));

    let am_items = vec![
        uniform_item("fuzzy", "Alarm Clock", "utility"),
        uniform_item("title-sub", "Camera", "media"),
        uniform_item("acronym", "Activity Monitor", "system"),
        uniform_item("prefix", "Amazon", "shopping"),
        uniform_item("exact", "AM", "radio"),
    ];
    let am_engine = SearchEngine::new(am_items, 8);
    let am_ids: Vec<String> = am_engine
        .query("am", 10)
        .results
        .into_iter()
        .map(|r| r.item.id)
        .collect();
    assert_eq!(am_ids, ["exact", "prefix", "acronym", "title-sub", "fuzzy"]);
}

#[test]
fn camel_case_acronym_ghd_and_word_acronym_gd_outrank_scattered_fuzzy() {
    let items = vec![
        uniform_item("gh-desktop", "GitHub Desktop", "git client"),
        uniform_item("ghost-data", "Ghost Data", "storage"),
        uniform_item("gold", "Goldfish", "pet"),
        uniform_item("google-drive", "Google Drive", "cloud"),
    ];
    let engine = SearchEngine::new(items, 8);

    let ghd_results = engine.query("ghd", 10).results;
    assert_eq!(ghd_results[0].item.id, "gh-desktop");
    if let Some(ghost) = ghd_results.iter().find(|r| r.item.id == "ghost-data") {
        assert!(ghd_results[0].score > ghost.score);
    }

    let gd_results = engine.query("gd", 10).results;
    let top_three: Vec<&str> = gd_results
        .iter()
        .take(3)
        .map(|r| r.item.id.as_str())
        .collect();
    assert!(top_three.contains(&"gh-desktop"));
    assert!(top_three.contains(&"google-drive"));
    assert!(top_three.contains(&"ghost-data"));
    assert!(!top_three.contains(&"gold"));
    let gh_score = gd_results
        .iter()
        .find(|r| r.item.id == "gh-desktop")
        .unwrap()
        .score;
    let gold_score = gd_results
        .iter()
        .find(|r| r.item.id == "gold")
        .unwrap()
        .score;
    assert!(gh_score > gold_score);
}

#[test]
fn mixed_cjk_english_prefix_outranks_substring_and_content() {
    let items = vec![
        uniform_item("content", "备忘录", "Sparkflow 笔记 同步"),
        uniform_item("title-sub", "我的 Sparkflow 笔记", "docs"),
        uniform_item("prefix", "Sparkflow 笔记", "docs"),
        uniform_item("open-term", "打开终端 Terminal", "shell"),
        uniform_item("other-term", "常用工具 打开终端 Terminal", "shell"),
    ];
    let engine = SearchEngine::new(items, 8);

    let sf_ids: Vec<String> = engine
        .query("sparkflow 笔", 10)
        .results
        .into_iter()
        .map(|r| r.item.id)
        .collect();
    assert_eq!(sf_ids, ["prefix", "title-sub", "content"]);

    let term_ids: Vec<String> = engine
        .query("打开终端 te", 10)
        .results
        .into_iter()
        .map(|r| r.item.id)
        .collect();
    assert_eq!(term_ids[0], "open-term");
    assert_eq!(term_ids[1], "other-term");
}

#[test]
fn frecency_record_selection_lifts_recent_app_within_same_tier_and_decays() {
    let items = vec![
        uniform_item("system-settings", "System Settings", "preferences"),
        uniform_item("sparkflow-studio", "Sparkflow Studio", "launcher"),
        uniform_item("ss-prefix", "SSH Client", "terminal"),
    ];
    let engine = SearchEngine::new(items, 8);
    let t0 = 1_700_000_000_u64;

    assert_eq!(engine.frecency_score("sparkflow-studio", t0), 0.0);

    // Selecting Sparkflow Studio once immediately lifts it above System Settings
    // within the Acronym tier, while still respecting Title Prefix ("SSH Client").
    engine.record_selection("sparkflow-studio", t0);
    let s0 = engine.frecency_score("sparkflow-studio", t0);
    assert!(s0 > 0.0);

    let half_life = FRECENCY_HALF_LIFE_SECS as u64;
    let s_half = engine.frecency_score("sparkflow-studio", t0 + half_life);
    assert!(
        (s_half - s0 * 0.5).abs() < 1e-9,
        "expected half-life decay: s0={s0}, s_half={s_half}"
    );

    let results = engine.query("ss", 10).results;
    let ids: Vec<&str> = results.iter().map(|r| r.item.id.as_str()).collect();
    assert_eq!(ids, ["ss-prefix", "sparkflow-studio", "system-settings"]);

    // Heavy historical usage (100x) does not squat forever: after 14 days,
    // a single fresh selection of System Settings overtakes Sparkflow Studio.
    for _ in 0..99 {
        engine.record_selection("sparkflow-studio", t0);
    }
    let s_hundred = engine.frecency_score("sparkflow-studio", t0);
    assert!(
        s_hundred < s0 * 10.0,
        "frequency must be logarithmically damped: s0={s0}, s_hundred={s_hundred}"
    );

    let two_weeks_later = t0 + 14 * 86_400;
    engine.record_selection("system-settings", two_weeks_later);
    assert!(
        engine.frecency_score("system-settings", two_weeks_later)
            > engine.frecency_score("sparkflow-studio", two_weeks_later)
    );
    let later_ids: Vec<String> = engine
        .query("ss", 10)
        .results
        .into_iter()
        .map(|r| r.item.id)
        .collect();
    assert_eq!(
        later_ids,
        ["ss-prefix", "system-settings", "sparkflow-studio"]
    );

    // Learned dynamic frecency persists across snapshot republish.
    engine.publish(vec![
        uniform_item("system-settings", "System Settings", "preferences"),
        uniform_item("sparkflow-studio", "Sparkflow Studio", "launcher"),
    ]);
    assert_eq!(engine.query("ss", 10).results[0].item.id, "system-settings");
    assert_eq!(engine.query("", 10).results[0].item.id, "system-settings");
}

#[test]
fn frecency_table_is_strictly_bounded_with_lru_eviction() {
    let engine = SearchEngine::new(Vec::new(), 4);
    let base_ts = 1_700_000_000_u64;

    for i in 0..MAX_FRECENCY_ENTRIES {
        engine.record_selection(&format!("item-{i}"), base_ts + i as u64);
    }
    assert_eq!(engine.tracked_frecency_len(), MAX_FRECENCY_ENTRIES);

    // Promote item-0 so item-1 becomes the least-recently-used entry.
    let promote_ts = base_ts + MAX_FRECENCY_ENTRIES as u64 + 1;
    engine.record_selection("item-0", promote_ts);
    assert_eq!(engine.tracked_frecency_len(), MAX_FRECENCY_ENTRIES);

    // Insert one more distinct item; item-1 must be evicted while item-0 survives.
    let overflow_ts = promote_ts + 1;
    engine.record_selection("item-overflow", overflow_ts);
    assert_eq!(engine.tracked_frecency_len(), MAX_FRECENCY_ENTRIES);
    assert_eq!(engine.frecency_score("item-1", overflow_ts), 0.0);
    assert!(engine.frecency_score("item-0", overflow_ts) > 0.0);
    assert!(engine.frecency_score("item-overflow", overflow_ts) > 0.0);

    // Sustained inserts never exceed MAX_FRECENCY_ENTRIES.
    for extra in 0..500 {
        engine.record_selection(&format!("extra-{extra}"), overflow_ts + 1 + extra as u64);
    }
    assert_eq!(engine.tracked_frecency_len(), MAX_FRECENCY_ENTRIES);
}

#[test]
fn concurrent_record_selection_and_query_is_safe_and_consistent() {
    let engine = Arc::new(SearchEngine::new(
        vec![
            uniform_item("vsc", "Visual Studio Code", "ide"),
            uniform_item("am", "Activity Monitor", "system"),
            uniform_item("ghd", "GitHub Desktop", "git"),
        ],
        8,
    ));

    let writer = {
        let engine = Arc::clone(&engine);
        thread::spawn(move || {
            for step in 0..300_u64 {
                let id = match step % 3 {
                    0 => "vsc",
                    1 => "am",
                    _ => "ghd",
                };
                engine.record_selection(id, 1_700_000_000 + step);
            }
        })
    };

    let readers = (0..4)
        .map(|_| {
            let engine = Arc::clone(&engine);
            thread::spawn(move || {
                for _ in 0..300 {
                    assert_eq!(engine.query("vsc", 5).results[0].item.id, "vsc");
                    assert_eq!(engine.query("ghd", 5).results[0].item.id, "ghd");
                    let _ = engine.frecency_score("am", 1_700_000_500);
                }
            })
        })
        .collect::<Vec<_>>();

    writer.join().unwrap();
    for reader in readers {
        reader.join().unwrap();
    }
    assert!(engine.frecency_score("vsc", 1_700_000_500) > 0.0);
}

#[test]
fn pinyin_initials_match_chinese_titles_without_ascii_aliases() {
    let items = vec![
        SearchItem::new("finder", "访达", "app"),
        SearchItem::new("settings", "系统设置", "app"),
        SearchItem::new("monitor", "活动监视器", "app"),
        SearchItem::new("notes", "备忘录", "app"),
        SearchItem::new("calc", "计算器", "app"),
        SearchItem::new("wechat", "微信", "app"),
        SearchItem::new("mixed", "Finder · 访达", "core"),
    ];
    let engine = SearchEngine::new(items, 8);

    for (query, expected_id) in [
        ("xtsz", "settings"),
        ("hdjsq", "monitor"),
        ("hdj", "monitor"),
        ("bwl", "notes"),
        ("jsq", "calc"),
        ("wx", "wechat"),
    ] {
        let results = engine.query(query, 5).results;
        assert_eq!(
            results.first().map(|r| r.item.id.as_str()),
            Some(expected_id),
            "pinyin initial query {query:?} should rank {expected_id:?} first, got {:?}",
            results.iter().map(|r| &r.item.id).collect::<Vec<_>>()
        );
    }

    let fd_ids = engine
        .query("fd", 5)
        .results
        .into_iter()
        .map(|r| r.item.id)
        .collect::<Vec<_>>();
    assert!(fd_ids.contains(&"finder".to_owned()));
    assert!(fd_ids.contains(&"mixed".to_owned()));
}

#[test]
fn keyword_latching_state_machine_weak_strong_misclick_and_switch() {
    let mut table = LatchingTable::new();
    let t0 = 1_700_000_000_000_u64;

    // Empty keyword or item_id is ignored
    assert_eq!(table.record_selection("   ", "item-a", t0), None);
    assert_eq!(table.record_selection("sf", "  ", t0), None);

    // 1st selection of A under "SF" (normalized to "sf") -> Weak(A)
    let e1 = table
        .record_selection("  SF ", "item-a", t0 + 1)
        .expect("first latch");
    assert_eq!(e1.item_id, "item-a");
    assert!(!e1.strong);

    // 2nd consecutive selection of A under "sf" -> promoted to Strong(A)
    let e2 = table
        .record_selection("sf", "item-a", t0 + 2)
        .expect("strong latch");
    assert_eq!(e2.item_id, "item-a");
    assert!(e2.strong);

    // Single accidental misclick on B while Strong(A) -> demotes A to Weak(A),
    // NEVER immediately promotes B to #1!
    let e3 = table
        .record_selection("sf", "item-b", t0 + 3)
        .expect("demoted latch");
    assert_eq!(e3.item_id, "item-a");
    assert!(!e3.strong);
    assert_eq!(table.get("sf"), Some(&e3));

    // Clicking A again immediately re-promotes back to Strong(A)
    let e4 = table
        .record_selection("sf", "item-a", t0 + 4)
        .expect("re-promoted");
    assert_eq!(e4.item_id, "item-a");
    assert!(e4.strong);

    // Now simulate intentional switch to B: 1st click demotes A, 2nd click switches to Weak(B),
    // 3rd click locks Strong(B)
    let d1 = table
        .record_selection("sf", "item-b", t0 + 5)
        .expect("demote A");
    assert_eq!(d1.item_id, "item-a");
    assert!(!d1.strong);

    let s2 = table
        .record_selection("sf", "item-b", t0 + 6)
        .expect("switch to Weak(B)");
    assert_eq!(s2.item_id, "item-b");
    assert!(!s2.strong);

    let s3 = table
        .record_selection("sf", "item-b", t0 + 7)
        .expect("promote Strong(B)");
    assert_eq!(s3.item_id, "item-b");
    assert!(s3.strong);
}

#[test]
fn keyword_latching_table_enforces_bounded_lru_eviction() {
    let mut table = LatchingTable::new();
    let base = 1_700_000_000_000_u64;
    for i in 0..MAX_LATCHING_ENTRIES {
        table.record_selection(&format!("kw-{i}"), &format!("item-{i}"), base + i as u64);
    }
    assert_eq!(table.len(), MAX_LATCHING_ENTRIES);

    // Touch kw-0 so kw-1 becomes LRU
    table.record_selection("kw-0", "item-0", base + MAX_LATCHING_ENTRIES as u64 + 1);
    assert_eq!(table.len(), MAX_LATCHING_ENTRIES);

    // Overflow evicts kw-1 while preserving kw-0
    table.record_selection(
        "kw-overflow",
        "item-overflow",
        base + MAX_LATCHING_ENTRIES as u64 + 2,
    );
    assert_eq!(table.len(), MAX_LATCHING_ENTRIES);
    assert!(table.get("kw-1").is_none());
    assert!(table.get("kw-0").is_some());
    assert!(table.get("kw-overflow").is_some());
}

#[test]
fn search_engine_keyword_latching_pins_choice_and_resists_single_misclick() {
    let items = vec![
        uniform_item("safari", "Safari", "web browser"),
        uniform_item("slack", "Slack", "team chat"),
        uniform_item("settings", "System Settings", "preferences"),
    ];
    let engine = SearchEngine::new(items, 8);

    // Before latching, "sa" matches Safari as prefix (#1) and Slack/Settings lower
    assert_eq!(engine.query("sa", 5).results[0].item.id, "safari");

    // 1st click on "slack" for query "s" -> Weak(slack) pins Slack to #1
    let e1 = engine
        .record_keyword_selection("s", "slack", 1_000)
        .expect("weak latch");
    assert!(!e1.strong);
    let r1 = engine.query("s", 5).results;
    assert_eq!(r1[0].item.id, "slack");
    assert!(r1[0].score <= CORE_SCORE_BUDGET);

    // 2nd click on "slack" -> Strong(slack)
    let e2 = engine
        .record_keyword_selection("s", "slack", 2_000)
        .expect("strong latch");
    assert!(e2.strong);
    assert_eq!(engine.query("s", 5).results[0].item.id, "slack");

    // Accidental single click on "safari" -> demotes Slack to Weak, Slack STILL ranks #1!
    let e3 = engine
        .record_keyword_selection("s", "safari", 3_000)
        .expect("demote slack");
    assert_eq!(e3.item_id, "slack");
    assert!(!e3.strong);
    assert_eq!(
        engine.query("s", 5).results[0].item.id,
        "slack",
        "single misclick must NOT dethrone Strong latched item"
    );

    // 2nd consecutive click on "safari" -> switches latch to Weak(safari), Safari now ranks #1!
    let e4 = engine
        .record_keyword_selection("s", "safari", 4_000)
        .expect("switch to safari");
    assert_eq!(e4.item_id, "safari");
    assert!(!e4.strong);
    assert_eq!(engine.query("s", 5).results[0].item.id, "safari");
}
