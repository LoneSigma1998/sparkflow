mod common;

use common::numbered_items;
use sparkflow_core_capability::ResourceScope;
use sparkflow_core_ir::parse_workflow;
use sparkflow_core_kernel::{KernelConfig, KernelError, SparkflowKernel};
use sparkflow_ui_protocol::{UiIntent, UiIntentKind};
use tempfile::tempdir;

#[test]
fn burst_queries_keep_sequences_monotonic_and_cache_bounded() {
    let workflow = parse_workflow(include_str!(
        "../../../protocols/workflow-schema/golden/workflow-v1.toml"
    ))
    .expect("workflow IR fixture parses");
    assert_eq!(workflow.id, "daily-backup");
    let search_scope = ResourceScope::exact(["search.query"]).expect("search scope");
    assert!(search_scope.contains("search.query"));

    let directory = tempdir().expect("kernel data directory");
    let mut config = KernelConfig::new(directory.path());
    config.blob_key = [0x42; 32];
    config.app_roots.clear();
    config.file_roots.clear();
    let kernel = SparkflowKernel::open(config).expect("kernel opens");
    let engine = kernel.search_engine();
    engine.publish(numbered_items(1_024, "burst"));
    let mut sequences = Vec::with_capacity(400);
    for request in 0..400 {
        let query = format!("burst workflow {:05}", (request * 37) % 1_024);
        let sequence = request as u64 + 1;
        let event = kernel
            .dispatch(UiIntent::new(
                sequence,
                UiIntentKind::SearchChanged {
                    query: query.clone(),
                },
            ))
            .expect("kernel accepts burst intent");
        assert!(
            matches!(event, sparkflow_core_kernel::KernelEvent::Accepted { sequence: value, .. } if value == sequence)
        );
        sequences.push(kernel.snapshot().sequence);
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
    assert_eq!(kernel.snapshot().sequence, 400);
    assert!(matches!(
        kernel.dispatch(UiIntent::new(400, UiIntentKind::Dismiss)),
        Err(KernelError::StaleIntent {
            sequence: 400,
            latest: 400
        })
    ));
}
