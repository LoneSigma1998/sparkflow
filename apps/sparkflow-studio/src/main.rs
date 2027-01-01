use sparkflow_studio::lifecycle::{CliOptions, StudioHost};

fn main() {
    let (options, token) = match CliOptions::from_environment() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("sparkflow-studio: {error}");
            std::process::exit(2);
        }
    };
    let mut host = match StudioHost::new(options, token) {
        Ok(host) => host,
        Err(error) => {
            eprintln!("sparkflow-studio: {error}");
            std::process::exit(1);
        }
    };
    if let Err(error) = host.run() {
        eprintln!("sparkflow-studio: {error}");
        std::process::exit(1);
    }
}
