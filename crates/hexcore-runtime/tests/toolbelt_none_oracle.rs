#![forbid(unsafe_code)]

//! Frozen verifier oracle confirming `ToolbeltProfile::none()` omits all tool specs
//! and verifying that inner `#![no_std]` rings (`hexcore-kernel` and `hexcore-app`)
//! contain zero vendor/experimental model strings or retired Tailscale domain checks.

use std::fs;
use std::path::Path;

use hexcore_runtime::{ToolbeltProfile, workspace_tool_specs_with_profile};

#[test]
fn toolbelt_profile_none_disables_all_core_and_optional_tools() {
    let profile = ToolbeltProfile::none();
    assert!(profile.disable_core_tools);
    assert!(workspace_tool_specs_with_profile(false, profile).is_empty());
    assert!(workspace_tool_specs_with_profile(true, profile).is_empty());
}

#[test]
fn default_toolbelt_profile_preserves_core_tools() {
    let profile = ToolbeltProfile::default();
    assert!(!profile.disable_core_tools);
    assert!(!workspace_tool_specs_with_profile(false, profile).is_empty());
}

fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let entries = fs::read_dir(dir).expect("read inner crate src dir");
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn inner_kernel_and_app_crates_contain_zero_vendor_model_or_tailscale_leaks() {
    let ws_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let forbidden = [
        "deepseek",
        "qwen",
        "kimi",
        "claude",
        "glm-",
        "gpt-",
        "nemotron",
        "minimax",
        "firefunction",
        "fireworks",
        "together",
        "openrouter",
        "baseten",
        "deepinfra",
        "groq",
        ".ts.net",
        "tailscale",
    ];

    let mut files = Vec::new();
    collect_rs_files(&ws_root.join("crates/hexcore-kernel/src"), &mut files);
    collect_rs_files(&ws_root.join("crates/hexcore-app/src"), &mut files);
    assert!(!files.is_empty());

    for file in files {
        let src = fs::read_to_string(&file).expect("read rust source");
        let lower = src.to_ascii_lowercase();
        for needle in forbidden {
            assert!(
                !lower.contains(needle),
                "inner crate `{}` leaked vendor/model/Tailscale token `{needle}` across adapter seam",
                file.display()
            );
        }
    }
}
