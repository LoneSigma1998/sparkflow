mod common;

use common::numbered_items;
use sparkflow_core_search::SearchEngine;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

#[test]
fn cold_hot_start_and_rcu_snapshot_reads_are_consistent() {
    let engine = Arc::new(SearchEngine::new(numbered_items(5_000, "local"), 64));
    let cold = engine.query("local workflow 00499", 5);
    assert!(!cold.results.is_empty());
    let hot_ids: Vec<_> = (0..32)
        .map(|_| {
            engine
                .query("local workflow 00499", 5)
                .results
                .into_iter()
                .map(|result| result.item.id)
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(hot_ids.windows(2).all(|pair| pair[0] == pair[1]));

    let barrier = Arc::new(Barrier::new(5));
    let sequences = Arc::new(Mutex::new(Vec::new()));
    let mut readers = Vec::new();
    for _ in 0..4 {
        let engine = Arc::clone(&engine);
        let barrier = Arc::clone(&barrier);
        let sequences = Arc::clone(&sequences);
        readers.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..100 {
                let response = engine.query("local workflow", 3);
                assert!(response.results.len() <= 3);
                sequences
                    .lock()
                    .expect("sequence mutex")
                    .push(response.sequence);
            }
        }));
    }
    barrier.wait();
    for generation in 1..=4 {
        let published = engine.publish(numbered_items(5_000, &format!("local-{generation}")));
        assert_eq!(published, generation);
        let snapshot = engine.snapshot();
        assert_eq!(snapshot.generation, generation);
        assert_eq!(snapshot.items.len(), 5_000);
    }
    for reader in readers {
        reader.join().expect("reader thread");
    }
    let mut sequences = sequences.lock().expect("sequence mutex").clone();
    sequences.sort_unstable();
    assert_eq!(sequences.len(), 400);
    assert!(sequences.windows(2).all(|pair| pair[0] < pair[1]));
}
