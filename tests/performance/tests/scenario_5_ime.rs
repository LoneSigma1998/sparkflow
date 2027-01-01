use sparkflow_platform_windows::{ImeCompositionState, ImeKey};

#[test]
fn ime_preedit_bursts_never_execute_or_corrupt_query_text() {
    let mut ime = ImeCompositionState::new();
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
}
