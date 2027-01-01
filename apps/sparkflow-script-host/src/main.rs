use sparkflow_script_host::{HostConfig, ScriptHostServer};
use std::path::PathBuf;

fn main() {
    if let Err(error) = run() {
        eprintln!("sparkflow-script-host: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), sparkflow_script_host::HostError> {
    let parent_dir = std::env::var_os("SPARKFLOW_SCRIPT_HOST_DIR").map(PathBuf::from);
    let (server, token) = ScriptHostServer::bind(HostConfig {
        parent_dir,
        ..HostConfig::default()
    })?;
    let endpoint = serde_json::json!({
        "socket": server.socket_path(),
        "token": token,
    });
    println!("{endpoint}");
    server.serve()
}
