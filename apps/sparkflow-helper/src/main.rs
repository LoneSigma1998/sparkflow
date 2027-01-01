fn main() {
    if let Err(error) = sparkflow_helper::run() {
        eprintln!("sparkflow-helper failed to start: {error}");
        std::process::exit(1);
    }
}
