use sparkflow_script_host::{HostConfig, ScriptHostServer};
use sparkflow_script_runtime::stdin_is_pipe_or_socket;
use std::path::PathBuf;
use std::sync::Arc;

fn main() {
    if let Err(error) = run() {
        eprintln!("sparkflow-script-host: {error}");
        std::process::exit(1);
    }
}

fn spawn_stdin_eof_monitor(server: Arc<ScriptHostServer>) {
    if !stdin_is_pipe_or_socket() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("sfsh-stdin-watch".into())
        .spawn(move || {
            use std::io::Read;
            let mut buf = [0u8; 64];
            let mut stdin = std::io::stdin().lock();
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        server.shutdown();
                        break;
                    }
                    Ok(_) => continue,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        server.shutdown();
                        break;
                    }
                }
            }
        });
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
    let server = Arc::new(server);
    spawn_stdin_eof_monitor(Arc::clone(&server));
    server.serve()
}
