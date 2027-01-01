use sparkflow_helper::{HelperCliAction, HelperCliOptions, helper_usage, helper_version};

fn main() {
    match HelperCliOptions::parse(std::env::args().skip(1)) {
        Ok(HelperCliAction::Help) => {
            println!("{}", helper_usage());
        }
        Ok(HelperCliAction::Version) => {
            println!("{}", helper_version());
        }
        Ok(HelperCliAction::Run(options)) => {
            if let Err(error) = sparkflow_helper::run_with_options(&options) {
                eprintln!("sparkflow-helper failed to start: {error}");
                std::process::exit(1);
            }
        }
        Err(error) => {
            eprintln!("sparkflow-helper: {error}");
            std::process::exit(2);
        }
    }
}
