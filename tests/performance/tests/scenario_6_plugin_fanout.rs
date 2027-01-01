use sparkflow_core_search::{
    CancellationToken, ResultSource, SearchEngine, SearchItem, SearchPlugin, SearchResult,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

struct FastPlugin {
    id: String,
}

impl SearchPlugin for FastPlugin {
    fn id(&self) -> &str {
        &self.id
    }

    fn query(
        &self,
        _query: &str,
        _cancel: &CancellationToken,
    ) -> Result<Vec<SearchResult>, String> {
        Ok(vec![SearchResult {
            item: SearchItem::new(format!("{}-result", self.id), "fast plugin", "plugin"),
            score: 0.9,
            source: ResultSource::Core,
        }])
    }
}

struct SlowPlugin {
    cancel_seen: Arc<AtomicBool>,
}

impl SearchPlugin for SlowPlugin {
    fn id(&self) -> &str {
        "slow"
    }

    fn query(&self, _query: &str, cancel: &CancellationToken) -> Result<Vec<SearchResult>, String> {
        for _ in 0..40 {
            if cancel.is_cancelled() {
                self.cancel_seen.store(true, Ordering::Release);
                return Ok(Vec::new());
            }
            thread::sleep(Duration::from_millis(10));
        }
        Ok(Vec::new())
    }
}

struct ErrorPlugin;

impl SearchPlugin for ErrorPlugin {
    fn id(&self) -> &str {
        "error"
    }

    fn query(
        &self,
        _query: &str,
        _cancel: &CancellationToken,
    ) -> Result<Vec<SearchResult>, String> {
        Err("intentional plugin failure".to_owned())
    }
}

#[test]
fn one_hundred_plugin_fanout_is_bounded_and_drops_stale_batches() {
    let engine = SearchEngine::with_plugin_workers(
        vec![SearchItem::new("local", "local result", "query")],
        100,
        100,
    );
    let cancel_seen = Arc::new(AtomicBool::new(false));
    let mut plugins: Vec<Arc<dyn SearchPlugin>> = vec![Arc::new(SlowPlugin {
        cancel_seen: Arc::clone(&cancel_seen),
    })];
    plugins.extend(
        (0..98)
            .map(|index| {
                Arc::new(FastPlugin {
                    id: format!("fast-{index}"),
                }) as Arc<dyn SearchPlugin>
            })
            .collect::<Vec<_>>(),
    );
    plugins.push(Arc::new(ErrorPlugin));

    let stale = engine.query_with_plugins("query", 20, plugins);
    let fresh = engine.query_with_plugins(
        "query",
        20,
        vec![Arc::new(FastPlugin {
            id: "fresh".to_owned(),
        })],
    );
    let stale_response = stale.collect();
    let fresh_response = fresh.collect();
    assert!(
        stale_response.results.is_empty(),
        "stale sequence must be dropped"
    );
    for _ in 0..20 {
        if cancel_seen.load(Ordering::Acquire) {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        cancel_seen.load(Ordering::Acquire),
        "slow plugin must observe cancellation"
    );
    assert!(
        fresh_response
            .results
            .iter()
            .any(|row| row.item.id == "local")
    );
    assert!(
        fresh_response
            .results
            .iter()
            .any(|row| row.item.id == "fresh-result")
    );
    assert!(fresh_response.results.len() <= 20);
}
