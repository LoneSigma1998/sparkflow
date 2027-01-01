use sparkflow_core_kernel::{KernelConfig, KernelEvent, SparkflowKernel};
use sparkflow_platform_windows::{ImeCompositionState, ImeKey};
use sparkflow_ui_protocol::{
    Key, KeyboardAction, KeyboardMode, KeyboardReducer, KeyboardState, UiIntent, UiIntentKind,
};
use tempfile::tempdir;

#[test]
fn ime_preedit_bursts_never_execute_or_corrupt_query_text() {
    let directory = tempdir().expect("kernel data directory");
    let mut config = KernelConfig::new(directory.path());
    config.blob_key = [0x42; 32];
    config.app_roots.clear();
    config.file_roots.clear();
    let kernel = SparkflowKernel::open(config).expect("kernel opens");
    let mut ime = ImeCompositionState::new();
    let mut reducer = KeyboardReducer::new(KeyboardState::new(KeyboardMode::PopoverForm, 1, 0));
    let mut query = String::new();
    ime.start();
    for preedit in ["p", "py", "pyn", "拼", "拼音", "か", "かな"] {
        query = preedit.to_owned();
        assert!(ime.composing);
        assert!(!ime.should_forward_key(ImeKey::ProcessKey));
        assert!(!ime.should_forward_key(ImeKey::Escape));
        assert!(!ime.should_forward_key(ImeKey::Return));
        assert!(ime.should_forward_key(ImeKey::Other));
        assert_eq!(query, preedit);
        reducer = KeyboardReducer::new(
            KeyboardState::new(KeyboardMode::PopoverForm, 1, 0).with_search_query(preedit),
        );
        assert_eq!(
            reducer.dispatch(Key::Other("composition-text".into())),
            KeyboardAction::Noop
        );
        assert_eq!(kernel.snapshot().sequence, 0);
    }
    assert_eq!(query, "かな");
    assert!(!ime.should_forward_key(ImeKey::Escape));
    assert!(
        ime.should_forward_key(ImeKey::Other),
        "Backspace is text input while composing"
    );
    ime.end();
    assert!(!ime.composing);
    assert!(ime.should_forward_key(ImeKey::Return));
    assert!(ime.should_forward_key(ImeKey::Escape));
    assert_eq!(reducer.dispatch(Key::Enter), KeyboardAction::SubmitForm);

    let event = kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: query.clone(),
            },
        ))
        .expect("committed query reaches the kernel");
    assert!(
        matches!(event, KernelEvent::Accepted { sequence: 1, action } if action == "search_changed")
    );
    assert_eq!(kernel.snapshot().sequence, 1);
    assert_eq!(kernel.snapshot().keyboard.search_query, query);
}
