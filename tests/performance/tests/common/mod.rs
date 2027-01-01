#![allow(dead_code)]

use sparkflow_core_search::SearchItem;

pub fn numbered_items(count: usize, prefix: &str) -> Vec<SearchItem> {
    (0..count)
        .map(|index| {
            SearchItem::new(
                format!("{prefix}-{index:05}"),
                format!("{prefix} workflow {index:05}"),
                format!("{prefix} content candidate {index:05}"),
            )
        })
        .collect()
}

pub fn fixture_items() -> Vec<SearchItem> {
    sparkflow_fixture_generator::generate_fixtures()
        .into_iter()
        .map(|candidate| {
            let mut item = SearchItem::new(
                candidate.id.to_string(),
                candidate.title,
                candidate.search_text,
            );
            item.source = candidate.kind;
            item.last_used_unix_ms = 1_700_000_000_000_u64.saturating_sub(candidate.id as u64);
            item.use_count = candidate.id % 17;
            item
        })
        .collect()
}
