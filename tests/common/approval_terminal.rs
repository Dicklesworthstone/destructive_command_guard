//! Run the CLI against isolated test policy with a real terminal for the
//! confirmation dialog. The other stream stays redirected, as it would for a
//! human reviewing a grant with JSON output piped to another process.
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Output};
use std::time::{Duration, Instant};

use portable_pty::{CommandBuilder, PtySize, native_pty_system};

const REQUEST: &str = "DCG_TEST_TERMINAL_REQUEST";

#[derive(serde::Serialize, serde::Deserialize)]
struct Review {
    cwd: PathBuf,
    env: std::collections::BTreeMap<String, String>,
    args: Vec<String>,
}

fn require_temp_path(path: &Path) {
    let tmp = std::env::temp_dir().canonicalize().unwrap();
    assert!(path.is_absolute() && !path.components().any(|c| c == Component::ParentDir));
    // A store or its parent directory may not have been created yet.
    let existing = path
        .ancestors()
        .find(|p| p.exists())
        .unwrap()
        .canonicalize()
        .unwrap();
    assert!(
        existing != tmp && existing.starts_with(tmp),
        "expected an isolated test path: {}",
        path.display()
    );
}

impl Review {
    fn check(&self) {
        require_temp_path(&self.cwd);
        require_temp_path(Path::new(&self.env["HOME"]));
        for key in [
            "USERPROFILE",
            "XDG_CONFIG_HOME",
            "DCG_CONFIG",
            "DCG_ALLOW_ONCE_PATH",
            "DCG_PENDING_EXCEPTIONS_PATH",
            "DCG_ALLOWLIST_SYSTEM_PATH",
        ] {
            if let Some(path) = self.env.get(key).filter(|p| !p.is_empty()) {
                require_temp_path(Path::new(path));
            }
        }
    }
}

// libtest is our cross-platform child process inside the terminal. Redirect the
// non-dialog stream before starting DCG, without passing arguments to a shell.
#[test]
#[ignore = "private terminal fixture invoked by approval tests"]
fn launch_dcg() {
    let Some(request) = std::env::var_os(REQUEST) else {
        return;
    };
    let request = Path::new(&request);
    require_temp_path(request);
    let review: Review = serde_json::from_slice(&fs::read(request).unwrap()).unwrap();
    review.check();
    let capture = fs::File::create_new(request.with_extension("output")).unwrap();
    let mut command = Command::new(crate::dcg_binary());
    command
        .args(&review.args)
        .env_clear()
        .envs(&review.env)
        .current_dir(review.cwd);
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    if review.args.iter().any(|arg| arg == "--json") {
        command.stdout(capture);
    } else {
        command.stderr(capture);
    }
    std::process::exit(command.status().unwrap().code().unwrap_or(1));
}

pub fn run(command: &Command, reply: &str) -> Output {
    assert_eq!(Path::new(command.get_program()), crate::dcg_binary());
    let review = Review {
        cwd: command.get_current_dir().expect("fixture cwd").to_owned(),
        env: command
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?.to_owned(), v?.to_str()?.to_owned())))
            .collect(),
        args: command
            .get_args()
            .map(|arg| arg.to_str().unwrap().to_owned())
            .collect(),
    };
    review.check();
    let capture = tempfile::tempdir().unwrap();
    let request = capture.path().join("arguments.json");
    fs::write(&request, serde_json::to_vec(&review).unwrap()).unwrap();
    let mut launch = CommandBuilder::new(std::env::current_exe().unwrap());
    launch.args([
        "--exact",
        "approval_terminal::launch_dcg",
        "--ignored",
        "--nocapture",
    ]);
    launch.env(REQUEST, &request);

    let pair = native_pty_system()
        .openpty(PtySize {
            rows: 50,
            cols: 180,
            ..PtySize::default()
        })
        .unwrap();
    let mut reader = pair.master.try_clone_reader().unwrap();
    let mut input = pair.master.take_writer().unwrap();
    let mut child = pair.slave.spawn_command(launch).unwrap();
    drop(pair.slave);

    let answers = reply.to_owned();
    let transcript = std::thread::spawn(move || {
        let mut answers = answers.lines();
        let mut scanned = 0;
        let mut data = Vec::new();
        let mut buffer = [0; 4096];
        loop {
            let count = reader.read(&mut buffer).unwrap();
            if count == 0 {
                return data;
            }
            data.extend_from_slice(&buffer[..count]);
            let prompts: [&[u8]; 3] = [
                b"Proceed? [y/N]:",
                b"Type 'FORCE' to confirm override:",
                b"[Q]uit:",
            ];
            let pending = &data[scanned..];
            if prompts
                .iter()
                .any(|p| pending.windows(p.len()).any(|text| text == *p))
            {
                let response = answers
                    .next()
                    .expect("missing test response to a terminal prompt");
                write!(input, "{response}\r").unwrap();
                input.flush().unwrap();
                scanned = data.len();
            }
        }
    });

    let started = Instant::now();
    let code = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status.exit_code();
        }
        if started.elapsed() > Duration::from_secs(20) {
            child.kill().unwrap();
            panic!("timed out awaiting approval dialog");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    drop(child);
    drop(pair.master);
    let dialog = transcript.join().unwrap();
    let redirected = fs::read(request.with_extension("output"))
        .unwrap_or_else(|err| panic!("{err}: {}", String::from_utf8_lossy(&dialog)));
    let (stdout, stderr) = if review.args.iter().any(|arg| arg == "--json") {
        (redirected, dialog)
    } else {
        (dialog, redirected)
    };
    #[cfg(unix)]
    let status = <ExitStatus as std::os::unix::process::ExitStatusExt>::from_raw(
        i32::try_from(code).unwrap() << 8,
    );
    #[cfg(windows)]
    let status = <ExitStatus as std::os::windows::process::ExitStatusExt>::from_raw(code);
    Output {
        status,
        stdout,
        stderr,
    }
}
