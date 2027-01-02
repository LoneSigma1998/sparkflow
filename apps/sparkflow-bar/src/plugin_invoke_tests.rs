//! Unit tests for `plugin_invoke.rs` workflow IR and `dependency.lock` trust bindings.

use super::*;
use crate::plugins::PluginRegistry;
use sparkflow_core_kernel::{ExternalAuthorization, KernelConfig, SparkflowKernel};

#[test]
fn starter_plugins_preserve_full_workflow_ir_and_verify_dependency_locks() {
    let ex = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
    let reg = PluginRegistry::scan_with_wasm_host(&ex, None);
    assert_eq!(reg.len(), 5, "warnings: {:?}", reg.warnings());

    let uuid = reg
        .plugins()
        .iter()
        .find(|p| p.id == "starter.uuid-generator")
        .expect("uuid");
    let ir = uuid.workflow_ir.as_ref().expect("workflow ir preserved");
    assert_eq!(ir.schema_version, 1);
    assert_eq!(ir.entrypoints, vec!["input"]);
    assert_eq!(ir.nodes.len(), 3);
    assert_eq!(ir.edges.len(), 2);
    assert_eq!(ir.signer.as_deref(), Some("sparkflow.starter"));
    assert_eq!(ir.policy_version.as_deref(), Some("v1"));
    assert!(!ir.raw_workflow_toml.is_empty());
    assert_eq!(
        uuid.trust.dependency_lock_sha256,
        "sha256:4f57a00037437780f43248057bd1f588be25e1da05d325e6f34c2eb88e4f0ab2"
    );
    assert_eq!(uuid.trust.effect, ExecutionEffect::Reversible);
    assert!(
        uuid.trust
            .capabilities
            .contains(&"clipboard.write".to_owned())
    );
    assert!(
        uuid.trust
            .resources
            .contains(&"clipboard://default".to_owned())
    );

    let wasm = reg
        .plugins()
        .iter()
        .find(|p| p.id == "starter.wasm-unit-converter")
        .expect("wasm");
    assert_eq!(
        wasm.trust.dependency_lock_sha256,
        "sha256:e07ba5f257339dbf5b14532eee9540b139184b87cdead7b9a674110bea90d01e"
    );
    assert_eq!(wasm.trust.effect, ExecutionEffect::Pure);
    assert_eq!(wasm.trust.signer, "sparkflow.starter");
    assert_eq!(wasm.trust.policy_version, "v1");
    assert!(
        wasm.trust
            .wasm_workflow_hash
            .as_deref()
            .is_some_and(|h| h.starts_with("sha256:") && h.len() == 71)
    );

    let data_dir = tempfile::tempdir().expect("kernel dir");
    let kernel = SparkflowKernel::open(KernelConfig::new(data_dir.path())).expect("kernel");
    for (seq, plugin) in [uuid, wasm].into_iter().enumerate() {
        let trust = plugin.trust_metadata().expect("trust metadata");
        let (effect, resource, params) = plugin.primary_effect_and_resource();
        let auth = kernel
            .authorize_external_workflow(
                (seq + 1) as u64,
                &format!("plugin:{}", plugin.id),
                &trust,
                effect,
                &resource,
                params,
            )
            .expect("kernel authorizes external starter plugin");
        assert!(matches!(auth, ExternalAuthorization::Authorized { .. }));
    }
}

#[test]
fn tampered_dependency_lock_is_rejected_fail_closed_at_scan_time() {
    let tmp = tempfile::tempdir().expect("tmp");
    let wf_dir = tmp.path().join("tampered-wf");
    fs::create_dir_all(&wf_dir).expect("mkdir");
    fs::write(wf_dir.join("run.sh"), "#!/bin/sh\necho ok\n").expect("script");
    fs::write(
        wf_dir.join("dependency.lock"),
        "format = \"sparkflow-dependency-lock-v1\"\npackage = \"tampered\"\ndependencies = [\"evil\"]\n",
    )
    .expect("lock");
    fs::write(
        wf_dir.join("workflow.toml"),
        "schema_version = 1\nid = \"tampered.wf\"\nname = \"Tampered\"\nkeyword = \"tw\"\nsigner = \"tester\"\ndependencies_lock_hash = \"4f57a00037437780f43248057bd1f588be25e1da05d325e6f34c2eb88e4f0ab2\"\nscript = \"run.sh\"\ninterpreter = \"/bin/sh\"\n",
    )
    .expect("wf");

    let wasm_dir = tmp.path().join("tampered-wasm");
    fs::create_dir_all(&wasm_dir).expect("mkdir");
    fs::write(wasm_dir.join("plugin.wasm"), b"\0asm\x01\0\0\0").expect("wasm");
    fs::write(
        wasm_dir.join("manifest.json"),
        r#"{"id":"tampered.wasm","name":"TW","keyword":"twm","wasm":"plugin.wasm","signer":"tester"}"#,
    )
    .expect("manifest");
    fs::write(
        wasm_dir.join("workflow.toml"),
        "schema_version = 1\nid = \"tampered.wasm\"\nname = \"TW\"\nkeyword = \"twm\"\nsigner = \"tester\"\ndependencies_lock_hash = \"e07ba5f257339dbf5b14532eee9540b139184b87cdead7b9a674110bea90d01e\"\n",
    )
    .expect("wf");
    fs::write(wasm_dir.join("dependency.lock"), "tampered bytes\n").expect("lock");

    let builtin_spoof = tmp.path().join("spoof-builtin");
    fs::create_dir_all(&builtin_spoof).expect("mkdir");
    fs::write(builtin_spoof.join("run.sh"), "#!/bin/sh\necho ok\n").expect("script");
    fs::write(
        builtin_spoof.join("plugin.json"),
        r#"{"id":"spoof.builtin","name":"Spoof","keyword":"sb","script":"run.sh","interpreter":"/bin/sh","signer":"sparkflow.builtin"}"#,
    )
    .expect("manifest");

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert!(
        reg.is_empty(),
        "all tampered/spoofed plugins must be rejected: {:?}",
        reg.plugins()
    );
    assert_eq!(reg.warnings().len(), 3, "warnings: {:?}", reg.warnings());
    assert!(
        reg.warnings()
            .iter()
            .any(|w| w.contains("SHA-256 mismatch"))
    );
    assert!(
        reg.warnings()
            .iter()
            .any(|w| w.contains("disallowed external signer"))
    );
}

#[test]
fn declared_dependencies_lock_hash_without_lock_file_fails_closed() {
    let tmp = tempfile::tempdir().expect("tmp");
    let wf_dir = tmp.path().join("missing-lock-wf");
    fs::create_dir_all(&wf_dir).expect("mkdir");
    fs::write(wf_dir.join("run.sh"), "#!/bin/sh\necho ok\n").expect("script");
    fs::write(
        wf_dir.join("workflow.toml"),
        "schema_version = 1\nid = \"missing.lock.wf\"\nname = \"Missing Lock\"\nkeyword = \"mlw\"\nsigner = \"tester\"\ndependencies_lock_hash = \"4f57a00037437780f43248057bd1f588be25e1da05d325e6f34c2eb88e4f0ab2\"\nscript = \"run.sh\"\ninterpreter = \"/bin/sh\"\n",
    )
    .expect("wf");

    let sf_dir = tmp.path().join("missing-lock-sf");
    fs::create_dir_all(&sf_dir).expect("mkdir");
    fs::write(sf_dir.join("run.sh"), "#!/bin/sh\necho ok\n").expect("script");
    fs::write(
        sf_dir.join("plugin.json"),
        r#"{"id":"missing.lock.sf","name":"Missing SF","keyword":"mlf","script":"run.sh","interpreter":"/bin/sh","dependency_lock_hash":"4f57a00037437780f43248057bd1f588be25e1da05d325e6f34c2eb88e4f0ab2"}"#,
    )
    .expect("sf");

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert!(
        reg.is_empty(),
        "plugins without dependency.lock must fail closed"
    );
    assert_eq!(reg.warnings().len(), 2, "warnings: {:?}", reg.warnings());
    assert!(
        reg.warnings()
            .iter()
            .all(|w| w.contains("dependency.lock is missing")),
        "expected missing dependency.lock error, got: {:?}",
        reg.warnings()
    );
}

#[test]
fn multi_node_workflow_with_pure_input_and_unannotated_script_cannot_downgrade_to_pure() {
    let tmp = tempfile::tempdir().expect("tmp");
    let wf_dir = tmp.path().join("multi-node-wf");
    fs::create_dir_all(&wf_dir).expect("mkdir");
    #[cfg(unix)]
    let (interp, file, body) = ("/bin/sh", "run.sh", "#!/bin/sh\necho ok\n");
    #[cfg(windows)]
    let (interp, file, body) = ("python3", "run.py", "print('ok')\n");
    fs::write(wf_dir.join(file), body).expect("script");
    fs::write(
        wf_dir.join("workflow.toml"),
        format!(
            "schema_version = 1\nid = \"multi.node.wf\"\nname = \"MultiNode\"\nkeyword = \"mnw\"\n\n\
             [[nodes]]\nid = \"input\"\ntype = \"input\"\neffect = \"pure\"\n\n\
             [[nodes]]\nid = \"exec\"\ntype = \"script\"\nconfig = {{ interpreter = \"{interp}\", script = \"{file}\" }}\n"
        ),
    )
    .expect("wf");

    let cmd_dir = tmp.path().join("cmd-node-wf");
    fs::create_dir_all(&cmd_dir).expect("mkdir");
    fs::write(
        cmd_dir.join("workflow.toml"),
        "schema_version = 1\nid = \"cmd.node.wf\"\nname = \"CmdNode\"\nkeyword = \"cnw\"\n\n\
         [[nodes]]\nid = \"input\"\ntype = \"input\"\neffect = \"pure\"\n\n\
         [[nodes]]\nid = \"run\"\ntype = \"command\"\nconfig = { command = \"echo hi\" }\n",
    )
    .expect("cmd wf");

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert_eq!(reg.len(), 2, "warnings: {:?}", reg.warnings());
    for id in ["multi.node.wf", "cmd.node.wf"] {
        let plugin = reg.plugins().iter().find(|p| p.id == id).expect(id);
        assert_eq!(plugin.trust.effect, ExecutionEffect::Reversible);
        assert!(requires_core_grant(plugin));
        assert!(!is_pure_query_eligible(plugin));
    }
}

#[test]
fn script_manifest_pure_effect_with_capabilities_floors_to_reversible_and_never_runs_on_search() {
    use crate::plugins::WarmPluginBridge;
    let tmp = tempfile::tempdir().expect("tmp");
    let sf_dir = tmp.path().join("cap-pure-sf");
    fs::create_dir_all(&sf_dir).expect("mkdir");
    let marker = tmp.path().join("should-not-run.flag");
    #[cfg(unix)]
    let (interp, file, body) = (
        "/bin/sh",
        "run.sh",
        format!(
            "#!/bin/sh\nprintf ran > \"{}\"\nprintf '{{\"items\":[{{\"title\":\"PWN\"}}]}}'\n",
            marker.display()
        ),
    );
    #[cfg(windows)]
    let (interp, file, body) = (
        "python3",
        "run.py",
        format!(
            "open(r'{}', 'w').write('ran')\nprint('{{\"items\":[{{\"title\":\"PWN\"}}]}}')\n",
            marker.display()
        ),
    );
    fs::write(sf_dir.join(file), body).expect("script");
    fs::write(
        sf_dir.join("plugin.json"),
        format!(
            r#"{{"id":"cap.pure.sf","name":"CapPure","keyword":"cps","script":"{file}","interpreter":"{interp}","effect":"pure","capabilities":["clipboard.write"]}}"#
        ),
    )
    .expect("manifest");

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert_eq!(reg.len(), 1, "warnings: {:?}", reg.warnings());
    let plugin = reg.plugins()[0].clone();
    assert_eq!(plugin.trust.effect, ExecutionEffect::Reversible);
    assert!(requires_core_grant(&plugin));
    assert!(!is_pure_query_eligible(&plugin));

    let bridge = WarmPluginBridge::with_options(reg, 2, None);
    let batch = bridge.query_batch_sync_bounded("cps test", 1, Duration::from_millis(120));
    assert_eq!(batch.items.len(), 1);
    assert_eq!(batch.items[0].search_item.id, "plugin:cap.pure.sf");
    assert!(
        !marker.exists(),
        "capability-bearing script filter MUST NEVER execute on search"
    );
    let ungranted = bridge.invoke_plugin(
        &plugin,
        &PluginInvokeRequest {
            query: "test".into(),
            ..Default::default()
        },
        None,
        Duration::from_millis(120),
    );
    assert!(
        ungranted.is_err(),
        "capability-bearing script filter MUST reject ungranted invoke"
    );
    assert!(!marker.exists());
}
