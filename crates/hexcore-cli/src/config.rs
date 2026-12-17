//! Re-exports non-secret persistent config and named profile helpers from [`hexcore_runtime::config`].

pub use hexcore_runtime::config::{
    UserConfig, default_config_path, load_config, save_config, validate_profile_name,
};
