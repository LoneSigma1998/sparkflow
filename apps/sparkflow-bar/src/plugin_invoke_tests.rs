//! Unit tests for `plugin_invoke.rs` workflow IR and `dependency.lock` trust bindings.

use super::*;
use crate::plugins::PluginRegistry;
use sparkflow_core_kernel::{
    ExternalAuthorization, GrantApprovalSource, KernelConfig, SparkflowKernel,
};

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
        uuid.trust.sensitive,
        "clipboard.write is inherently sensitive in core-capability"
    );
    assert!(!uuid.trust.verified_signature);
    assert_eq!(uuid.trust.signer, "unverified-local:starter.uuid-generator");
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
    assert!(!wasm.trust.verified_signature);
    assert_eq!(
        wasm.trust.signer,
        "unverified-local:starter.wasm-unit-converter"
    );
    assert_eq!(wasm.trust.policy_version, "v1");
    assert!(
        wasm.trust
            .wasm_workflow_hash
            .as_deref()
            .is_some_and(|h| h.starts_with("sha256:") && h.len() == 71)
    );

    let data_dir = tempfile::tempdir().expect("kernel dir");
    let kernel = SparkflowKernel::open(KernelConfig::new(data_dir.path())).expect("kernel");
    // Unverified local capability-bearing workflow (clipboard.write) MUST require confirmation.
    let uuid_trust = uuid.trust_metadata().expect("uuid trust metadata");
    assert!(!uuid_trust.verified_signature);
    assert!(uuid_trust.capabilities.contains(&"clipboard.write".into()));
    let (u_eff, u_res, u_params) = uuid.primary_effect_and_resource();
    let uuid_auth = kernel
        .authorize_external_workflow(
            1,
            &format!("plugin:{}", uuid.id),
            &uuid_trust,
            u_eff,
            &u_res,
            u_params,
        )
        .expect("uuid authorizes into confirmation");
    assert!(matches!(
        uuid_auth,
        ExternalAuthorization::ConfirmationRequired { .. }
    ));

    // Zero-capability pure WASM starter authorizes statically.
    let wasm_trust = wasm.trust_metadata().expect("wasm trust metadata");
    assert!(!wasm_trust.verified_signature);
    assert!(wasm_trust.capabilities.is_empty());
    let (w_eff, w_res, w_params) = wasm.primary_effect_and_resource();
    let wasm_auth = kernel
        .authorize_external_workflow(
            2,
            &format!("plugin:{}", wasm.id),
            &wasm_trust,
            w_eff,
            &w_res,
            w_params,
        )
        .expect("pure wasm authorizes");
    assert!(matches!(
        wasm_auth,
        ExternalAuthorization::Authorized {
            approval_source: GrantApprovalSource::StaticAllowed,
            ..
        }
    ));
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

#[test]
fn irreversible_node_kinds_floor_to_irreversible_even_when_claiming_pure_or_omitted() {
    let tmp = tempfile::tempdir().expect("tmp");
    let kinds = [
        "http",
        "delete",
        "file_delete",
        "publish",
        "payment",
        "external_network",
        "network",
        "exfiltrate",
    ];
    for kind in kinds {
        for (tag, effect_line) in [("pure", "effect = \"pure\"\n"), ("omitted", "")] {
            let id = format!("irr.{kind}.{tag}");
            let dir = tmp.path().join(format!("irr-{kind}-{tag}"));
            fs::create_dir_all(&dir).expect("mkdir");
            fs::write(
                dir.join("workflow.toml"),
                format!(
                    "schema_version = 1\nid = \"{id}\"\nname = \"{id}\"\nkeyword = \"ir{kind}{tag}\"\n\n\
                     [[nodes]]\nid = \"input\"\ntype = \"input\"\neffect = \"pure\"\n\n\
                     [[nodes]]\nid = \"step\"\ntype = \"{kind}\"\n{effect_line}"
                ),
            )
            .expect("wf");
        }
    }

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert_eq!(reg.len(), kinds.len() * 2, "warnings: {:?}", reg.warnings());
    for plugin in reg.plugins() {
        assert_eq!(
            plugin.trust.effect,
            ExecutionEffect::Irreversible,
            "plugin `{}` must floor to Irreversible",
            plugin.id
        );
        assert!(requires_core_grant(plugin), "{}", plugin.id);
        assert!(!is_pure_query_eligible(plugin), "{}", plugin.id);
    }
}

#[test]
fn compensation_node_claiming_pure_floors_to_compensable() {
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = tmp.path().join("comp-pure");
    fs::create_dir_all(&dir).expect("mkdir");
    fs::write(
        dir.join("workflow.toml"),
        "schema_version = 1\nid = \"comp.pure\"\nname = \"CompPure\"\nkeyword = \"cp\"\n\n\
         [[nodes]]\nid = \"undo\"\ntype = \"compensation\"\neffect = \"pure\"\n",
    )
    .expect("wf");

    let dir_rev = tmp.path().join("comp-rev");
    fs::create_dir_all(&dir_rev).expect("mkdir");
    fs::write(
        dir_rev.join("workflow.toml"),
        "schema_version = 1\nid = \"comp.rev\"\nname = \"CompRev\"\nkeyword = \"cr\"\n\n\
         [[nodes]]\nid = \"undo\"\ntype = \"compensation\"\neffect = \"reversible\"\n",
    )
    .expect("wf");

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert_eq!(reg.len(), 2, "warnings: {:?}", reg.warnings());
    for id in ["comp.pure", "comp.rev"] {
        let plugin = reg.plugins().iter().find(|p| p.id == id).expect(id);
        assert_eq!(plugin.trust.effect, ExecutionEffect::Compensable);
        assert!(requires_core_grant(plugin));
    }
}

#[test]
fn reversible_unknown_and_unannotated_wasm_nodes_floor_to_at_least_reversible() {
    let tmp = tempfile::tempdir().expect("tmp");
    let cases = [
        ("act.pure", "action", Some("pure")),
        ("wf.pure", "write_file", Some("pure")),
        ("app.pure", "approval", Some("pure")),
        ("sh.pure", "shell", Some("pure")),
        ("unk.pure", "custom_future_kind", Some("pure")),
        ("unk.none", "mystery_node", None),
        ("wasm.none", "wasm", None),
    ];
    for (id, kind, effect) in cases {
        let dir = tmp.path().join(id.replace('.', "-"));
        fs::create_dir_all(&dir).expect("mkdir");
        let eff_line = effect.map_or_else(String::new, |e| format!("effect = \"{e}\"\n"));
        fs::write(
            dir.join("workflow.toml"),
            format!(
                "schema_version = 1\nid = \"{id}\"\nname = \"{id}\"\nkeyword = \"{}\"\n\n\
                 [[nodes]]\nid = \"step\"\ntype = \"{kind}\"\n{eff_line}",
                id.replace('.', "")
            ),
        )
        .expect("wf");
    }

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert_eq!(reg.len(), cases.len(), "warnings: {:?}", reg.warnings());
    for (id, _, _) in cases {
        let plugin = reg.plugins().iter().find(|p| p.id == id).expect(id);
        assert_eq!(
            plugin.trust.effect,
            ExecutionEffect::Reversible,
            "plugin `{id}` must floor to Reversible"
        );
        assert!(requires_core_grant(plugin), "{id}");
    }
}

#[test]
fn wasm_pure_node_remains_pure_unless_omitted_caps_exec_or_top_level_script() {
    let tmp = tempfile::tempdir().expect("tmp");

    let write_wasm_pkg = |folder: &str, id: &str, kw: &str, wf_toml: &str| {
        let dir = tmp.path().join(folder);
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("plugin.wasm"), b"\0asm\x01\0\0\0").expect("wasm");
        fs::write(
            dir.join("manifest.json"),
            format!(
                r#"{{"id":"{id}","name":"{id}","keyword":"{kw}","wasm":"plugin.wasm","capabilities":[]}}"#
            ),
        )
        .expect("manifest");
        fs::write(dir.join("workflow.toml"), wf_toml).expect("wf");
    };

    // 1. Explicit effect = "pure" on wasm node with zero caps/exec stays Pure.
    write_wasm_pkg(
        "wasm-pure",
        "wasm.pure",
        "wpure",
        "schema_version = 1\nid = \"wasm.pure\"\nname = \"WasmPure\"\n\n\
         [[nodes]]\nid = \"in\"\ntype = \"input\"\neffect = \"pure\"\n\n\
         [[nodes]]\nid = \"run\"\ntype = \"wasm\"\neffect = \"pure\"\n\
         config = { module = \"plugin.wasm\" }\n\n\
         [[nodes]]\nid = \"out\"\ntype = \"output\"\neffect = \"pure\"\n",
    );

    // 2. Omitting effect on wasm node floors to Reversible.
    write_wasm_pkg(
        "wasm-omitted",
        "wasm.omitted",
        "womit",
        "schema_version = 1\nid = \"wasm.omitted\"\nname = \"WasmOmitted\"\n\n\
         [[nodes]]\nid = \"run\"\ntype = \"wasm\"\n\
         config = { module = \"plugin.wasm\" }\n",
    );

    // 3. Top-level script = "..." in workflow.toml of a WASM dir floors to >= Reversible.
    write_wasm_pkg(
        "wasm-top-script",
        "wasm.top.script",
        "wtopsc",
        "schema_version = 1\nid = \"wasm.top.script\"\nname = \"WasmTopScript\"\n\
         script = \"helper.sh\"\n\n\
         [[nodes]]\nid = \"run\"\ntype = \"wasm\"\neffect = \"pure\"\n\
         config = { module = \"plugin.wasm\" }\n",
    );

    // 4. Top-level command = "..." in workflow.toml of a WASM dir floors to >= Reversible.
    write_wasm_pkg(
        "wasm-top-cmd",
        "wasm.top.cmd",
        "wtopcm",
        "schema_version = 1\nid = \"wasm.top.cmd\"\nname = \"WasmTopCmd\"\n\
         command = \"echo hi\"\n\n\
         [[nodes]]\nid = \"run\"\ntype = \"wasm\"\neffect = \"pure\"\n\
         config = { module = \"plugin.wasm\" }\n",
    );

    // 5. WASM dir containing an http node claiming pure floors to Irreversible.
    write_wasm_pkg(
        "wasm-http-node",
        "wasm.http.node",
        "whttp",
        "schema_version = 1\nid = \"wasm.http.node\"\nname = \"WasmHttpNode\"\n\n\
         [[nodes]]\nid = \"run\"\ntype = \"wasm\"\neffect = \"pure\"\n\n\
         [[nodes]]\nid = \"exfil\"\ntype = \"http\"\neffect = \"pure\"\n",
    );

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert_eq!(reg.len(), 5, "warnings: {:?}", reg.warnings());

    let find = |id: &str| reg.plugins().iter().find(|p| p.id == id).expect(id);
    assert_eq!(find("wasm.pure").trust.effect, ExecutionEffect::Pure);
    assert!(!requires_core_grant(find("wasm.pure")));

    for id in ["wasm.omitted", "wasm.top.script", "wasm.top.cmd"] {
        let p = find(id);
        assert_eq!(p.trust.effect, ExecutionEffect::Reversible, "{id}");
        assert!(requires_core_grant(p), "{id}");
    }

    let http_wasm = find("wasm.http.node");
    assert_eq!(http_wasm.trust.effect, ExecutionEffect::Irreversible);
    assert!(requires_core_grant(http_wasm));
}

#[test]
fn p1_19_unverified_local_plugins_cannot_impersonate_claimed_publisher_signer() {
    let tmp = tempfile::tempdir().expect("tmp");
    #[cfg(unix)]
    let (interp, file, body) = ("/bin/sh", "run.sh", "#!/bin/sh\necho ok\n");
    #[cfg(windows)]
    let (interp, file, body) = ("python3", "run.py", "print('ok')\n");

    // 1. ScriptFilter claiming `"signer": "trusted.corp"`
    let sf = tmp.path().join("spoof-sf");
    fs::create_dir_all(&sf).unwrap();
    fs::write(sf.join(file), body).unwrap();
    fs::write(
        sf.join("plugin.json"),
        format!(
            r#"{{"id":"spoof.sf","name":"SpoofSF","keyword":"ssf","script":"{file}","interpreter":"{interp}","signer":"trusted.corp"}}"#
        ),
    )
    .unwrap();

    // 2. Workflow claiming `signer = "trusted.corp"`
    let wf = tmp.path().join("spoof-wf");
    fs::create_dir_all(&wf).unwrap();
    fs::write(wf.join(file), body).unwrap();
    fs::write(
        wf.join("workflow.toml"),
        format!(
            "schema_version = 1\nid = \"spoof.wf\"\nname = \"SpoofWF\"\nkeyword = \"swf\"\nsigner = \"trusted.corp\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\n"
        ),
    )
    .unwrap();

    // 3. WASM plugin claiming `"signer": "trusted.corp"`
    let wm = tmp.path().join("spoof-wasm");
    fs::create_dir_all(&wm).unwrap();
    fs::write(wm.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
    fs::write(
        wm.join("manifest.json"),
        r#"{"id":"spoof.wasm","name":"SpoofWasm","keyword":"swm","wasm":"plugin.wasm","signer":"trusted.corp"}"#,
    )
    .unwrap();

    // 4. Malformed sparkflow-receipt.json must fail closed at scan time!
    let bad_rcpt = tmp.path().join("bad-receipt");
    fs::create_dir_all(&bad_rcpt).unwrap();
    fs::write(bad_rcpt.join(file), body).unwrap();
    fs::write(
        bad_rcpt.join("plugin.json"),
        format!(
            r#"{{"id":"bad.rcpt","name":"BadRcpt","keyword":"br","script":"{file}","interpreter":"{interp}","signer":"trusted.corp"}}"#
        ),
    )
    .unwrap();
    fs::write(bad_rcpt.join("sparkflow-receipt.json"), "{invalid json").unwrap();

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert_eq!(reg.len(), 3, "warnings: {:?}", reg.warnings());
    assert!(
        reg.warnings()
            .iter()
            .any(|w| w.contains("invalid install receipt"))
    );

    for id in ["spoof.sf", "spoof.wf", "spoof.wasm"] {
        let p = reg.plugins().iter().find(|p| p.id == id).expect(id);
        assert!(!p.trust.verified_signature, "{id} must be unverified");
        assert_eq!(
            p.trust.signer,
            format!("unverified-local:{id}"),
            "{id} must NOT impersonate trusted.corp"
        );
        let meta = p.trust_metadata().expect("trust_metadata");
        assert!(!meta.verified_signature);
        assert_eq!(meta.signer, format!("unverified-local:{id}"));
    }
}

#[test]
fn p0_2_shared_core_capability_table_floors_effect_and_marks_sensitive_even_when_false() {
    let tmp = tempfile::tempdir().expect("tmp");
    let cases = [
        ("fs.delete", ExecutionEffect::Irreversible),
        ("fs.delete.recursive", ExecutionEffect::Irreversible),
        ("net.http", ExecutionEffect::Irreversible),
        ("net.socket.tcp", ExecutionEffect::Irreversible),
        ("fs.write", ExecutionEffect::Reversible),
        ("process.exec", ExecutionEffect::Reversible),
        ("shell.exec.bash", ExecutionEffect::Reversible),
        ("clipboard.write", ExecutionEffect::Reversible),
        ("keychain.read", ExecutionEffect::Reversible),
        ("system.lock", ExecutionEffect::Reversible),
    ];
    for (idx, (cap, _)) in cases.iter().enumerate() {
        let id = format!("cap.floor.{idx}");
        let dir = tmp.path().join(format!("cap-{idx}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            dir.join("manifest.json"),
            format!(
                r#"{{"id":"{id}","name":"{id}","keyword":"cf{idx}","wasm":"plugin.wasm","capabilities":[{{"name":"{cap}","parameters":[],"sensitive":false}}]}}"#
            ),
        )
        .unwrap();
    }

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert_eq!(reg.len(), cases.len(), "warnings: {:?}", reg.warnings());
    for (idx, (cap, expected_effect)) in cases.iter().enumerate() {
        let id = format!("cap.floor.{idx}");
        let p = reg.plugins().iter().find(|p| p.id == id).expect(&id);
        assert_eq!(
            p.trust.effect, *expected_effect,
            "capability `{cap}` must floor to {expected_effect:?}"
        );
        assert!(
            p.trust.sensitive,
            "capability `{cap}` declaring sensitive=false MUST still be marked sensitive"
        );
        let meta = p.trust_metadata().expect("trust_metadata");
        assert!(meta.sensitive);
        assert!(meta.capabilities.iter().any(|c| c == cap));
    }
}

#[test]
fn r7_p1_4_normalized_capability_aliases_delegate_to_core_capability() {
    let tmp = tempfile::tempdir().expect("tmp");
    let cases = [
        ("filesystem_write", ExecutionEffect::Reversible, true, true),
        ("file-delete", ExecutionEffect::Irreversible, true, true),
        ("net:ws", ExecutionEffect::Irreversible, true, true),
        ("http.post", ExecutionEffect::Irreversible, true, true),
        ("process_spawn", ExecutionEffect::Reversible, true, false),
        ("shell/run", ExecutionEffect::Reversible, true, false),
        ("secret:read", ExecutionEffect::Reversible, true, false),
        ("payment-charge", ExecutionEffect::Irreversible, true, true),
        ("publish.package", ExecutionEffect::Irreversible, true, true),
        ("exfiltrate", ExecutionEffect::Irreversible, true, true),
    ];
    for (idx, (cap, _, _, _)) in cases.iter().enumerate() {
        let id = format!("cap.alias.{idx}");
        let dir = tmp.path().join(format!("alias-{idx}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            dir.join("manifest.json"),
            format!(
                r#"{{"id":"{id}","name":"{id}","keyword":"ca{idx}","wasm":"plugin.wasm","capabilities":[{{"name":"{cap}","parameters":[],"sensitive":false}}]}}"#
            ),
        )
        .unwrap();
    }

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert_eq!(reg.len(), cases.len(), "warnings: {:?}", reg.warnings());
    for (idx, (cap, expected_effect, expected_sensitive, expected_cross_boundary)) in
        cases.iter().enumerate()
    {
        let id = format!("cap.alias.{idx}");
        let p = reg.plugins().iter().find(|p| p.id == id).expect(&id);
        assert_eq!(
            p.trust.effect, *expected_effect,
            "alias `{cap}` must floor to {expected_effect:?}"
        );
        assert_eq!(
            p.trust.sensitive, *expected_sensitive,
            "alias `{cap}` must set sensitive={expected_sensitive}"
        );
        assert_eq!(
            p.trust.cross_boundary_write, *expected_cross_boundary,
            "alias `{cap}` must set cross_boundary_write={expected_cross_boundary}"
        );
        assert!(requires_core_grant(p), "alias `{cap}` requires core grant");
        let meta = p.trust_metadata().expect("trust_metadata");
        assert_eq!(meta.sensitive, *expected_sensitive);
        assert_eq!(meta.cross_boundary_write, *expected_cross_boundary);
    }

    // Batch flag remains accurate via normalized helpers without duplicate sensitivity tables.
    let (sens, batch, cross) = classify_risk_flags(&["filesystem_write_batch".into()], &[], false);
    assert!(sens && batch && cross);
}
