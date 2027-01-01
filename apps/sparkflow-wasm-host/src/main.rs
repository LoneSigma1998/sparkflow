use sparkflow_core_protocol::SessionToken;
use sparkflow_wasm_host::WasmHostServer;
use std::error::Error;
use std::io;

fn main() {
    if let Err(error) = run() {
        eprintln!("sparkflow-wasm-host failed: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let socket = std::env::var_os("SPARKFLOW_WASM_HOST_SOCKET").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "SPARKFLOW_WASM_HOST_SOCKET is not set",
        )
    })?;
    let token = std::env::var("SPARKFLOW_WASM_HOST_SESSION_TOKEN").map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "SPARKFLOW_WASM_HOST_SESSION_TOKEN is not set",
        )
    })?;
    let validator = SessionToken::from_hex(&token)?;
    WasmHostServer::new(socket, validator)?.serve()?;
    Ok(())
}
