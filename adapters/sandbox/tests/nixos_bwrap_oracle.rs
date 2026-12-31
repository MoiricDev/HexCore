//! Verifier oracle for NixOS / non-FHS `bwrap` discovery, probe binary resolution,
//! and confined sandbox `PATH` construction.

#[cfg(target_os = "linux")]
mod linux_oracle {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use hexcore_kernel::lease::LeaseState;
    use hexcore_kernel::ledger::{WorkItemId, WorkerId};
    use hexcore_ports::containment::{
        ConfinedCommand, EvaluatorTier, GateDecision, InterventionVerdict, OsSandboxPort,
        PolicyEvaluator, PolicyGate, ResolvedArgs, attest_sandbox_confined,
    };
    use hexcore_sandbox::LinuxOsSandbox;

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    struct AllowAllRule;

    impl PolicyEvaluator for AllowAllRule {
        fn evaluator_id(&self) -> &'static str {
            "allow-all-oracle"
        }

        fn tier(&self) -> EvaluatorTier {
            EvaluatorTier::Tier0FastPredicate
        }

        fn evaluate(&mut self, _args: &ResolvedArgs) -> InterventionVerdict {
            InterventionVerdict::Proceed
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let base = if std::path::Path::new("/data/tmp").is_dir() {
                PathBuf::from("/data/tmp")
            } else {
                std::env::temp_dir()
            };
            let path = base.join(format!(
                "hexcore-nixos-bwrap-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create oracle tempdir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn resolves_bwrap_from_nixos_and_user_paths_without_fhs_usr_bin() {
        let root = TempDir::new("resolve");
        let missing_fhs = root.0.join("usr/bin/bwrap");
        let nix_sw = root.0.join("run/current-system/sw/bin/bwrap");
        let user_local = root.0.join("home/user/.local/bin/bwrap");

        // 1. When only user ~/.local/bin/bwrap exists (and FHS/system paths are absent),
        //    resolver must find ~/.local/bin/bwrap.
        fs::create_dir_all(user_local.parent().expect("parent")).expect("mkdir local bin");
        fs::write(&user_local, b"#!/bin/sh\n").expect("write stub bwrap");
        let found_user = hexcore_sandbox::resolve_bwrap_with(
            &[missing_fhs.as_path(), nix_sw.as_path()],
            Some(&root.0.join("home/user")),
            None,
        );
        assert_eq!(found_user, user_local);

        // 2. When /run/current-system/sw/bin/bwrap exists, system NixOS path takes precedence.
        fs::create_dir_all(nix_sw.parent().expect("parent")).expect("mkdir nix sw");
        fs::write(&nix_sw, b"#!/bin/sh\n").expect("write stub sw bwrap");
        let found_sw = hexcore_sandbox::resolve_bwrap_with(
            &[missing_fhs.as_path(), nix_sw.as_path()],
            Some(&root.0.join("home/user")),
            None,
        );
        assert_eq!(found_sw, nix_sw);

        // 3. When only PATH contains bwrap, PATH lookup finds it.
        let path_dir = root.0.join("custom-path-bin");
        let path_bwrap = path_dir.join("bwrap");
        fs::create_dir_all(&path_dir).expect("mkdir custom path");
        fs::write(&path_bwrap, b"#!/bin/sh\n").expect("write stub path bwrap");
        let found_path = hexcore_sandbox::resolve_bwrap_with(
            &[missing_fhs.as_path()],
            None,
            Some(path_dir.as_os_str()),
        );
        assert_eq!(found_path, path_bwrap);
    }

    #[test]
    fn resolves_probe_true_without_fhs_usr_bin_true() {
        let root = TempDir::new("probe");
        let missing_fhs = root.0.join("usr/bin/true");
        let nix_true = root.0.join("run/current-system/sw/bin/true");
        fs::create_dir_all(nix_true.parent().expect("parent")).expect("mkdir nix sw");
        fs::write(&nix_true, b"#!/bin/sh\n").expect("write stub true");

        let (bin, args) =
            hexcore_sandbox::resolve_probe_true_with(&[missing_fhs.as_path(), nix_true.as_path()]);
        assert_eq!(bin, nix_true);
        assert!(args.is_empty());

        let (fallback_bin, fallback_args) =
            hexcore_sandbox::resolve_probe_true_with(&[missing_fhs.as_path()]);
        assert_eq!(fallback_bin, PathBuf::from("/bin/sh"));
        assert_eq!(fallback_args, &["-c", "true"]);
    }

    #[test]
    fn confined_sandbox_path_includes_nixos_system_sw_bin_and_verifies_when_bwrap_present() {
        assert!(
            hexcore_sandbox::SANDBOX_DEFAULT_PATH.contains("/run/current-system/sw/bin"),
            "sandbox PATH must include /run/current-system/sw/bin for NixOS: {}",
            hexcore_sandbox::SANDBOX_DEFAULT_PATH
        );

        let default_bwrap = hexcore_sandbox::resolve_default_bwrap();
        if !default_bwrap.is_file() {
            return;
        }
        let mut sbx = LinuxOsSandbox::default();
        let attestation = sbx
            .verify_confinement()
            .expect("verify_confinement must succeed when resolved bwrap exists");
        let confined_proof = attest_sandbox_confined(&attestation).expect("valid attestation");

        let ws = TempDir::new("ws");
        let mut lease_state = LeaseState::new(WorkItemId(99));
        let lease_guard = lease_state.claim_lease(WorkerId(1), 0).unwrap();
        let mut gate = PolicyGate::new();
        gate.register(Box::new(AllowAllRule));
        let proof = match gate.evaluate(ResolvedArgs {
            tool_name: String::from("spawn"),
            call_id: String::from("c-nixos"),
            canonical_json: String::from("{\"cmd\":\"env\"}"),
        }) {
            GateDecision::Cleared { proof, .. } => proof,
            other => panic!("unexpected gate decision: {other:?}"),
        };

        let out = sbx
            .spawn_confined(
                ConfinedCommand {
                    program: String::from("/usr/bin/env"),
                    args: vec![],
                    workspace_root: ws.0.to_string_lossy().into_owned(),
                    is_mcp_server: false,
                    masked_rel_paths: Vec::new(),
                },
                lease_guard.proof(),
                proof,
                &confined_proof,
            )
            .expect("bwrap env succeeds on NixOS and FHS");
        assert_eq!(out.exit_code, 0);
        assert!(
            out.stdout_preview.contains("/run/current-system/sw/bin"),
            "confined PATH missing /run/current-system/sw/bin: {}",
            out.stdout_preview
        );
        let _ = lease_guard.commit(&mut lease_state);
    }
}
