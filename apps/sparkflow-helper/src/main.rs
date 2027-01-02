use sparkflow_helper::{
    HelperCliAction, HelperCliOptions, helper_usage, helper_version, run_self_test,
};

fn main() {
    match HelperCliOptions::parse(std::env::args().skip(1)) {
        Ok(HelperCliAction::Help) => {
            println!("{}", helper_usage());
        }
        Ok(HelperCliAction::Version) => {
            println!("{}", helper_version());
        }
        Ok(HelperCliAction::SelfTest(options)) => {
            let report = run_self_test(&options);
            match serde_json::to_string_pretty(&report) {
                Ok(json) => println!("{json}"),
                Err(error) => {
                    eprintln!("sparkflow-helper failed to serialize self-test report: {error}");
                    std::process::exit(1);
                }
            }
            if !report.passed {
                std::process::exit(1);
            }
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
