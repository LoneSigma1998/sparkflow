//! Studio's cold-path process lifecycle and command-line boundary.

use crate::assets::AssetLoader;
use crate::bridge::{BridgeError, FrontendBridge, StudioControlClient};
use std::io::{self, BufRead};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};
use thiserror::Error;

pub const DEFAULT_TOKEN_ENV: &str = "SPARKFLOW_STUDIO_TOKEN";
const DEFAULT_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliOptions {
    pub socket: PathBuf,
    pub token_env: String,
    pub assets_dir: Option<PathBuf>,
    pub headless_smoke: bool,
    pub close_after_ms: Option<u64>,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            socket: PathBuf::from("sparkflow-core.sock"),
            token_env: DEFAULT_TOKEN_ENV.to_owned(),
            assets_dir: None,
            headless_smoke: false,
            close_after_ms: None,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CliError {
    #[error("missing value for {0}")]
    MissingValue(&'static str),
    #[error("invalid UTF-8 argument")]
    InvalidArgument,
    #[error("unknown argument: {0}")]
    UnknownArgument(String),
    #[error("passing a session token on the command line is forbidden")]
    TokenInArgv,
    #[error("invalid close delay: {0}")]
    InvalidCloseDelay(String),
    #[error("token environment variable name is empty")]
    EmptyTokenEnv,
}

impl CliOptions {
    pub fn parse<I, S>(args: I) -> Result<Self, CliError>
    where
        I: IntoIterator<Item = S>,
        S: Into<std::ffi::OsString>,
    {
        let mut options = Self::default();
        let mut args = args.into_iter().map(|arg| {
            arg.into()
                .into_string()
                .map_err(|_| CliError::InvalidArgument)
        });
        let _program = args.next().transpose()?;
        while let Some(argument) = args.next().transpose()? {
            match argument.as_str() {
                "--socket" => {
                    let value = args
                        .next()
                        .transpose()?
                        .ok_or(CliError::MissingValue("--socket"))?;
                    if value.is_empty() {
                        return Err(CliError::MissingValue("--socket"));
                    }
                    options.socket = PathBuf::from(value);
                }
                "--token-env" => {
                    let value = args
                        .next()
                        .transpose()?
                        .ok_or(CliError::MissingValue("--token-env"))?;
                    if value.trim().is_empty() {
                        return Err(CliError::EmptyTokenEnv);
                    }
                    options.token_env = value;
                }
                "--assets-dir" => {
                    let value = args
                        .next()
                        .transpose()?
                        .ok_or(CliError::MissingValue("--assets-dir"))?;
                    if value.is_empty() {
                        return Err(CliError::MissingValue("--assets-dir"));
                    }
                    options.assets_dir = Some(PathBuf::from(value));
                }
                "--headless-smoke" => options.headless_smoke = true,
                "--close-after-ms" => {
                    let value = args
                        .next()
                        .transpose()?
                        .ok_or(CliError::MissingValue("--close-after-ms"))?;
                    options.close_after_ms = Some(
                        value
                            .parse()
                            .map_err(|_| CliError::InvalidCloseDelay(value))?,
                    );
                }
                "--token" => return Err(CliError::TokenInArgv),
                value if value.starts_with("--token=") => return Err(CliError::TokenInArgv),
                value => return Err(CliError::UnknownArgument(value.to_owned())),
            }
        }
        Ok(options)
    }

    pub fn from_environment() -> Result<(Self, Vec<u8>), StudioError> {
        let options = Self::parse(std::env::args_os())?;
        let token = read_token_from_env(&options.token_env)?;
        Ok((options, token))
    }
}

pub fn read_token_from_env(name: &str) -> Result<Vec<u8>, StudioError> {
    if name.trim().is_empty() {
        return Err(StudioError::Cli(CliError::EmptyTokenEnv));
    }
    let value = std::env::var(name).map_err(|_| StudioError::MissingToken(name.to_owned()))?;
    // The process must not retain the clear-text token in its environment after this point.
    unsafe { std::env::remove_var(name) };
    let bytes = hex::decode(value.trim())
        .map_err(|_| StudioError::InvalidToken("token must be 32-byte hex".to_owned()))?;
    if bytes.len() != 32 {
        return Err(StudioError::InvalidToken(
            "token must be exactly 32 bytes".to_owned(),
        ));
    }
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StudioState {
    Starting,
    Authenticated,
    Ready,
    Closing,
    Exited,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StudioCommand {
    WindowClosed,
    CloseWindow,
    FrontendLine(String),
}

#[derive(Debug, Error)]
pub enum StudioError {
    #[error("CLI error: {0}")]
    Cli(#[from] CliError),
    #[error("session token environment variable {0} is missing")]
    MissingToken(String),
    #[error("invalid session token: {0}")]
    InvalidToken(String),
    #[error("bridge error: {0}")]
    Bridge(#[from] BridgeError),
    #[error("asset error: {0}")]
    Asset(#[from] crate::assets::AssetError),
    #[error("stdio reader failed: {0}")]
    StdioReader(String),
}

#[derive(Debug)]
enum StdioEvent {
    Line(String),
    Eof,
    Error(String),
}

static TERMINATION_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_sigterm(_: libc::c_int) {
    TERMINATION_REQUESTED.store(true, Ordering::Release);
}

fn install_termination_handler() {
    #[cfg(unix)]
    unsafe {
        let _ = libc::signal(
            libc::SIGTERM,
            handle_sigterm as *const () as libc::sighandler_t,
        );
        let _ = libc::signal(
            libc::SIGINT,
            handle_sigterm as *const () as libc::sighandler_t,
        );
    }
}

pub struct StudioHost {
    options: CliOptions,
    token: Vec<u8>,
    state: StudioState,
    client: Option<StudioControlClient>,
    frontend: FrontendBridge,
    assets: Option<AssetLoader>,
    buffers: Vec<Vec<u8>>,
}

impl std::fmt::Debug for StudioHost {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StudioHost")
            .field("options", &self.options)
            .field("state", &self.state)
            .field("client_connected", &self.client.is_some())
            .field("assets_configured", &self.assets.is_some())
            .finish_non_exhaustive()
    }
}

impl StudioHost {
    pub fn new(options: CliOptions, token: Vec<u8>) -> Result<Self, StudioError> {
        if token.len() != 32 {
            return Err(StudioError::InvalidToken(
                "token must be exactly 32 bytes".to_owned(),
            ));
        }
        let assets = options
            .assets_dir
            .as_ref()
            .map(|directory| AssetLoader::new(directory, 16 * 1024 * 1024))
            .transpose()?;
        if let Some(loader) = assets.as_ref() {
            // Validate the entry point before connecting to Core so malformed local assets fail closed.
            loader.load("index.html")?;
        }
        Ok(Self {
            options,
            token,
            state: StudioState::Starting,
            client: None,
            frontend: FrontendBridge::new(DEFAULT_MAX_PAYLOAD_BYTES),
            assets,
            buffers: Vec::new(),
        })
    }

    pub fn state(&self) -> StudioState {
        self.state
    }

    pub fn assets(&self) -> Option<&AssetLoader> {
        self.assets.as_ref()
    }

    fn validate_assets(&self) -> Result<(), StudioError> {
        if let Some(loader) = self.assets.as_ref() {
            loader.load("index.html")?;
        }
        Ok(())
    }

    pub fn handle_command(
        &mut self,
        command: StudioCommand,
    ) -> Result<Option<String>, StudioError> {
        match command {
            StudioCommand::WindowClosed | StudioCommand::CloseWindow => {
                self.close();
                Ok(None)
            }
            StudioCommand::FrontendLine(line) => {
                let close_requested = line_requests_close(&line);
                let client = self
                    .client
                    .as_mut()
                    .ok_or(StudioError::Bridge(BridgeError::Disconnected))?;
                let response = self.frontend.handle_json_line(&line, client)?;
                if close_requested {
                    self.close();
                }
                Ok(Some(response))
            }
        }
    }

    pub fn run(&mut self) -> Result<(), StudioError> {
        install_termination_handler();
        self.validate_assets()?;
        let token = std::mem::take(&mut self.token);
        let client = StudioControlClient::connect(&self.options.socket, &token);
        let mut token = token;
        token.fill(0);
        let client = client?;
        self.client = Some(client);
        self.state = StudioState::Authenticated;
        self.state = StudioState::Ready;
        let result = if self.options.headless_smoke {
            self.run_headless_smoke()
        } else if let Some(delay) = self.options.close_after_ms {
            self.wait_for_close(Duration::from_millis(delay))
        } else {
            self.run_stdio()
        };
        self.close();
        result
    }

    fn run_headless_smoke(&mut self) -> Result<(), StudioError> {
        self.validate_assets()?;
        let client = self
            .client
            .as_mut()
            .ok_or(StudioError::Bridge(BridgeError::Disconnected))?;
        for method in ["workflow.list", "audit.verify_chain", "studio.close"] {
            let response = client.call(method, b"{}")?;
            if response.status_code >= 400 {
                return Err(StudioError::Bridge(BridgeError::RpcRejected {
                    status: response.status_code,
                    message: response.error_message,
                }));
            }
            if method == "studio.close" {
                break;
            }
        }
        Ok(())
    }

    fn wait_for_close(&mut self, delay: Duration) -> Result<(), StudioError> {
        let deadline = Instant::now() + delay;
        while Instant::now() < deadline {
            if TERMINATION_REQUESTED.load(Ordering::Acquire) {
                return Ok(());
            }
            std::thread::sleep(
                Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
        Ok(())
    }

    fn run_stdio(&mut self) -> Result<(), StudioError> {
        let (sender, receiver) = mpsc::channel();
        spawn_stdio_reader(sender)?;
        loop {
            if TERMINATION_REQUESTED.load(Ordering::Acquire) {
                return Ok(());
            }
            match receiver.recv_timeout(Duration::from_millis(50)) {
                Ok(StdioEvent::Line(line)) => {
                    let close_requested = line_requests_close(&line);
                    let client = self
                        .client
                        .as_mut()
                        .ok_or(StudioError::Bridge(BridgeError::Disconnected))?;
                    let response = self.frontend.handle_json_line(&line, client)?;
                    println!("{response}");
                    if close_requested {
                        return Ok(());
                    }
                }
                Ok(StdioEvent::Eof) => return Ok(()),
                Ok(StdioEvent::Error(error)) => return Err(StudioError::StdioReader(error)),
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            }
        }
    }

    pub fn close(&mut self) {
        if self.state == StudioState::Exited {
            return;
        }
        self.state = StudioState::Closing;
        self.client.take();
        self.buffers.clear();
        self.token.fill(0);
        self.token.clear();
        self.state = StudioState::Exited;
    }
}

impl Drop for StudioHost {
    fn drop(&mut self) {
        self.close();
    }
}

fn spawn_stdio_reader(sender: Sender<StdioEvent>) -> Result<(), StudioError> {
    std::thread::Builder::new()
        .name("sparkflow-studio-stdio".to_owned())
        .spawn(move || {
            let stdin = io::stdin();
            for line in stdin.lock().lines() {
                match line {
                    Ok(line) => {
                        if sender.send(StdioEvent::Line(line)).is_err() {
                            return;
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(StdioEvent::Error(error.to_string()));
                        return;
                    }
                }
            }
            let _ = sender.send(StdioEvent::Eof);
        })
        .map(|_| ())
        .map_err(|error| StudioError::StdioReader(error.to_string()))
}

fn line_requests_close(line: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|value| {
            value
                .get("method")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .is_some_and(|method| method == "studio.close")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn cli_rejects_token_in_argv_and_accepts_env_name() {
        let args = [OsString::from("studio"), OsString::from("--token=deadbeef")];
        assert_eq!(CliOptions::parse(args), Err(CliError::TokenInArgv));
        let options = CliOptions::parse([
            OsString::from("studio"),
            OsString::from("--socket"),
            OsString::from("/tmp/core.sock"),
            OsString::from("--token-env"),
            OsString::from("CUSTOM_TOKEN"),
            OsString::from("--headless-smoke"),
        ])
        .expect("valid options");
        assert_eq!(options.token_env, "CUSTOM_TOKEN");
        assert!(options.headless_smoke);
    }

    #[test]
    fn token_is_removed_from_environment_after_read() {
        let name = "SPARKFLOW_STUDIO_TEST_TOKEN";
        unsafe { std::env::set_var(name, "11".repeat(32)) };
        let token = read_token_from_env(name).expect("token");
        assert_eq!(token, vec![0x11; 32]);
        assert!(std::env::var(name).is_err());
    }

    #[test]
    fn close_clears_state_and_buffers() {
        let options = CliOptions::default();
        let mut host = StudioHost::new(options, vec![7; 32]).expect("host");
        host.buffers.push(vec![1, 2, 3]);
        host.close();
        assert_eq!(host.state(), StudioState::Exited);
        assert!(host.buffers.is_empty());
    }

    #[test]
    fn configured_assets_are_retained_and_index_is_validated() {
        let directory = tempfile::tempdir().expect("tempdir");
        std::fs::write(directory.path().join("index.html"), b"<main />").expect("index");
        let options = CliOptions {
            assets_dir: Some(directory.path().to_path_buf()),
            ..CliOptions::default()
        };
        let host = StudioHost::new(options, vec![7; 32]).expect("host");
        let loader = host.assets().expect("assets retained");
        assert_eq!(loader.load("index.html").expect("index").body, b"<main />");
    }
}
