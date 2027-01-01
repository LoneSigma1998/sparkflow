fn main() {
    if let Err(error) = sparkflow_package_signer::run_cli(std::env::args().skip(1)) {
        eprintln!("{error}");
        std::process::exit(2);
    }
}
