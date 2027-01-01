mod common;

use common::fixture_items;
use sparkflow_core_search::SearchEngine;

#[test]
fn fifty_thousand_mixed_unicode_rows_have_stable_top_k_ordering() {
    let items = fixture_items();
    assert_eq!(items.len(), 50_000);
    let engine = SearchEngine::new(items, 64);
    for query in ["文件", "日本語", "한국어", "build", "🚀"] {
        let first = engine.query(query, 12);
        let second = engine.query(query, 12);
        let first_ids: Vec<_> = first
            .results
            .iter()
            .map(|row| row.item.id.clone())
            .collect();
        let second_ids: Vec<_> = second
            .results
            .iter()
            .map(|row| row.item.id.clone())
            .collect();
        assert_eq!(first_ids, second_ids, "unstable result order for {query}");
        assert!(
            !first.results.is_empty(),
            "no results for mixed query {query}"
        );
        assert!(first.results.len() <= 12);
        assert!(first.results.iter().all(|row| {
            let text = format!("{} {}", row.item.title, row.item.content).to_lowercase();
            text.contains(&query.to_lowercase())
        }));
    }

    let prefix = engine.query("Build release", 8);
    assert!(
        prefix
            .results
            .first()
            .is_some_and(|row| row.item.title.starts_with("Build release"))
    );
    let substring = engine.query("staging", 8);
    assert!(
        substring.results.first().is_some_and(|row| row
            .item
            .content
            .to_lowercase()
            .contains("staging"))
    );

    let fuzzy = engine.query("bld rls", 8);
    assert!(
        !fuzzy.results.is_empty(),
        "subsequence fuzzy query returned nothing"
    );
    assert!(
        fuzzy
            .results
            .first()
            .is_some_and(|row| row.item.title.starts_with("Build release")),
        "subsequence fuzzy ranking lost the contiguous Build release prefix"
    );
}
