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
        Some("allocate") => {
            let mut workspace = vec![0u8; 64 * 1024 * 1024];
            for page in workspace.chunks_mut(4096) {
                page[0] = 1;
            }
            std::hint::black_box(workspace);
        }
        Some("children") => {
            let mut workers = Vec::new();
            for _ in 0..12 {
                match Command::new("/worker").arg("child").spawn() {
                    Ok(child) => workers.push(child),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        println!("Task limit reached");
                        break;
                    }
                    Err(error) => panic!("worker launch failed: {error}"),
                }
            }
            for mut child in workers {
                child.kill().unwrap();
                child.wait().unwrap();
            }
        }
        Some("seccomp") => {
            let error = std::net::TcpListener::bind("127.0.0.1:0").unwrap_err();
            assert_eq!(error.raw_os_error(), Some(38));
            assert!(std::fs::read("/worker").unwrap().starts_with(b"\x7fELF"));
            println!("Socket creation refused");
        }
        Some("hold-input") => {
            assert_eq!(std::fs::read("/input").unwrap(), b"private");
            std::thread::sleep(Duration::from_secs(30));
        }
        Some("no-input") => {
            assert_eq!(std::fs::read("/input").unwrap_err().kind(), io::ErrorKind::NotFound);
            println!("Input unavailable");
        }
        Some("input") => {
            let input = std::fs::read("/input").unwrap();
            assert!(std::fs::OpenOptions::new().write(true).open("/input").is_err());
            io::stdout().write_all(&input).unwrap();
        }
        Some("input-archive") => {
            for path in ["/input/left.txt", "/input/nested/right.txt"] {
                let contents = std::fs::read(path).unwrap();
                assert!(std::fs::OpenOptions::new().write(true).open(path).is_err());
                io::stdout().write_all(&contents).unwrap();
            }
            assert!(std::fs::write("/input/new.txt", b"rejected").is_err());
            std::fs::write("/work/new.txt", b"allowed").unwrap();
        }
        Some("workspace") => {
            let note = std::path::Path::new("/work/note");
            assert!(!note.exists());
            std::fs::write(note, b"Hello from the private workspace\n").unwrap();
            let too_large = vec![b'a'; 128 * 1024];
            let failure = std::fs::write("/work/large", too_large).unwrap_err();
            assert_eq!(failure.raw_os_error(), Some(28));
            io::stdout().write_all(&std::fs::read(note).unwrap()).unwrap();
        }
        Some("workspace-quota") => {
            let outside = std::fs::write("/outside", b"rejected").unwrap_err();
            assert_eq!(outside.kind(), io::ErrorKind::ReadOnlyFilesystem);
            let file = "/work/blocks";
            let errno = match std::fs::write(file, [1; 8192]) {
                Ok(()) => 0,
                Err(error) => error.raw_os_error().unwrap(),
            };
            let bytes = std::fs::metadata(file).unwrap().len();
            println!("{bytes} {errno}");
        }
        Some("binary") => io::stdout().write_all(b"\0\xff\n").unwrap(),
        Some("limit") => io::stdout().write_all(&[b'x'; 4096]).unwrap(),
        Some("flood") => io::stdout().write_all(&[b'x'; 4097]).unwrap(),
        _ => println!("Hosted worker ready"),
    }
    ExitCode::SUCCESS
}
