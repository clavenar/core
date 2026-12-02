use std::process::{Command, ExitCode};
use std::time::Duration;

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("parent") => {
            let status = Command::new("/worker").arg("child").status().unwrap();
            assert!(status.success());
        }
        Some("child") => std::thread::sleep(Duration::from_secs(30)),
        _ => println!("Hosted worker ready"),
    }
    ExitCode::SUCCESS
}
