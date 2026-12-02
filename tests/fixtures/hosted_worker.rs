use std::io::{self, Write};
use std::process::{Command, ExitCode};
use std::time::Duration;

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("parent") => {
            let status = Command::new("/worker").arg("child").status().unwrap();
            assert!(status.success());
        }
        Some("child") => std::thread::sleep(Duration::from_secs(30)),
        Some("burn") => loop {
            std::hint::black_box(());
        },
        Some("binary") => io::stdout().write_all(b"\0\xff\n").unwrap(),
        Some("limit") => io::stdout().write_all(&[b'x'; 4096]).unwrap(),
        Some("flood") => io::stdout().write_all(&[b'x'; 4097]).unwrap(),
        _ => println!("Hosted worker ready"),
    }
    ExitCode::SUCCESS
}
