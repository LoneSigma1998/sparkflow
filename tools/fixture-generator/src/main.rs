use sparkflow_fixture_generator::{generate_fixtures, write_jsonl, write_jsonl_file};
use std::env;
use std::io;

fn main() -> io::Result<()> {
    let records = generate_fixtures();
    match env::args().nth(1).as_deref() {
        Some("--output") => {
            let path = env::args().nth(2).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "--output requires a path")
            })?;
            write_jsonl_file(&records, path)?;
        }
        Some(argument) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown argument {argument}; use --output <path>"),
            ));
        }
        None => {
            let stdout = io::stdout();
            let lock = stdout.lock();
            write_jsonl(&records, lock)?;
        }
    }
    Ok(())
}
