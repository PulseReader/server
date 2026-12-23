use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use russh::keys::{Algorithm, PrivateKey, key::safe_rng};

const PROGRAM: &str = env!("CARGO_BIN_EXE_pulse-server");

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        _ = fs::remove_dir_all(&self.0);
    }
}

fn folder(name: &str) -> Folder {
    let dir = std::env::temp_dir().join(format!("pulse-cli-{name}-{}", std::process::id()));
    _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("logs")).unwrap();
    Folder(dir.canonicalize().unwrap())
}

fn public_key(dir: &Path, name: &str) -> PathBuf {
    let key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
    let path = dir.join(format!("{name}.pub"));
    fs::write(&path, key.public_key().to_openssh().unwrap()).unwrap();
    path
}

fn run(args: &[&str], input: Option<&str>) -> Output {
    let mut child = Command::new(PROGRAM)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    if let Some(input) = input {
        stdin.write_all(input.as_bytes()).unwrap();
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[track_caller]
fn works(args: &[&str], input: Option<&str>) -> String {
    let output = run(args, input);
    assert!(
        output.status.success(),
        "{args:?}: {}",
        text(&output.stderr)
    );
    text(&output.stdout)
}

#[track_caller]
fn fails(args: &[&str], input: Option<&str>) -> String {
    let output = run(args, input);
    assert!(!output.status.success(), "{args:?} worked");
    text(&output.stderr)
}

#[test]
fn users_can_be_added_listed_and_removed() {
    let dir = folder("users");
    let config = dir.0.join("config.toml");
    let config = config.to_str().unwrap();
    let logs = dir.0.join("logs");
    let logs = logs.to_str().unwrap();
    let alice = public_key(&dir.0, "alice");
    fs::write(
        config,
        format!(
            "# my settings\nhost_key = \"{}/host_key\"\npaths = [\"{logs}\"]\n",
            dir.0.display()
        ),
    )
    .unwrap();
    fs::set_permissions(config, fs::Permissions::from_mode(0o640)).unwrap();

    let added = works(
        &[
            "user",
            "add",
            "alice",
            "--key-file",
            alice.to_str().unwrap(),
            "--config",
            config,
        ],
        None,
    );
    assert!(added.contains("Added alice"), "{added}");
    works(
        &[
            "user",
            "add",
            "bob",
            "--password",
            "--folder",
            logs,
            "--config",
            config,
        ],
        Some("a long enough password\n"),
    );
    let keys = format!("{}/deploy.keys", dir.0.display());
    works(
        &[
            "user",
            "add",
            "deploy",
            "--authorized-keys",
            &keys,
            "--config",
            config,
        ],
        None,
    );

    let listed = works(&["user", "list", "--config", config], None);
    let lines: Vec<_> = listed.lines().collect();
    assert_eq!(lines.len(), 3, "{listed}");
    assert!(
        lines[0].starts_with("alice ") && lines[0].contains("1 key"),
        "{listed}"
    );
    assert!(
        lines[1].contains("password") && lines[1].contains(logs),
        "{listed}"
    );
    assert!(lines[2].contains("deploy.keys"), "{listed}");

    let settings = fs::read_to_string(config).unwrap();
    assert!(settings.starts_with("# my settings\n"), "{settings}");
    assert!(settings.contains("$argon2id$"), "{settings}");
    assert_eq!(
        fs::metadata(config).unwrap().permissions().mode() & 0o777,
        0o640
    );
    works(&["check", "--config", config], None);

    works(&["user", "remove", "bob", "--config", config], None);
    works(&["user", "remove", "deploy", "--config", config], None);
    let listed = works(&["user", "list", "--config", config], None);
    assert_eq!(listed.lines().count(), 1, "{listed}");
    let only = fails(&["user", "remove", "alice", "--config", config], None);
    assert!(only.contains("only user"), "{only}");
    let names: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with('.'))
        .collect();
    assert!(names.is_empty(), "{names:?}");
}

#[test]
fn a_settings_file_is_made_for_the_first_user() {
    let dir = folder("first");
    let config = dir.0.join("new.toml");
    let config = config.to_str().unwrap();
    let key = public_key(&dir.0, "me");
    let added = works(
        &[
            "user",
            "add",
            "me",
            "--key-file",
            key.to_str().unwrap(),
            "--config",
            config,
        ],
        None,
    );
    assert!(added.contains("Made"), "{added}");
    assert!(
        fs::read_to_string(config)
            .unwrap()
            .contains("name = \"me\"")
    );
}

#[test]
fn mistakes_leave_the_settings_alone() {
    let dir = folder("mistakes");
    let config = dir.0.join("config.toml");
    let config = config.to_str().unwrap();
    let key = public_key(&dir.0, "alice");
    let key = key.to_str().unwrap();
    works(
        &[
            "user",
            "add",
            "alice",
            "--key-file",
            key,
            "--config",
            config,
        ],
        None,
    );
    let before = fs::read_to_string(config).unwrap();
    let private = dir.0.join("id_ed25519");
    fs::write(&private, "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n").unwrap();

    for (args, input, wanted) in [
        (
            vec!["user", "add", "alice", "--key-file", key],
            None,
            "already a user",
        ),
        (vec!["user", "add", "bob"], None, "required"),
        (
            vec![
                "user",
                "add",
                "bob",
                "--key-file",
                private.to_str().unwrap(),
            ],
            None,
            ".pub",
        ),
        (
            vec!["user", "add", "bob", "--key", "ssh-ed25519 junk"],
            None,
            "isn't a public key",
        ),
        (
            vec!["user", "add", "b o b", "--password"],
            Some("a long enough password\n"),
            "can't be a user name",
        ),
        (
            vec!["user", "add", "bob", "--password"],
            Some("short\n"),
            "12 characters",
        ),
        (
            vec![
                "user",
                "add",
                "bob",
                "--key-file",
                key,
                "--folder",
                "/no/such/folder",
            ],
            None,
            "isn't a folder",
        ),
        (
            vec!["--path", "/tmp", "user", "add", "bob", "--key-file", key],
            None,
            "--folder",
        ),
        (
            vec!["user", "remove", "nobody"],
            None,
            "no user called nobody",
        ),
    ] {
        let args: Vec<_> = args.into_iter().chain(["--config", config]).collect();
        let error = fails(&args, input);
        assert!(error.contains(wanted), "{args:?}: {error}");
        assert!(!error.contains("Caused by"), "{args:?}: {error}");
    }
    assert_eq!(fs::read_to_string(config).unwrap(), before);
}

#[test]
fn every_command_explains_itself() {
    for args in [
        &["--help"][..],
        &["-h"],
        &["help"],
        &["check", "--help"],
        &["help", "check"],
        &["hash-password", "--help"],
        &["user", "--help"],
        &["help", "user"],
        &["user", "add", "--help"],
        &["user", "add", "-h"],
        &["help", "user", "add"],
        &["user", "remove", "--help"],
        &["user", "list", "--help"],
        &["user", "help", "list"],
    ] {
        let help = works(args, None);
        assert!(help.contains("Usage: pulse-server"), "{args:?}: {help}");
        assert!(help.contains("Example"), "{args:?}: {help}");
    }
    let add = works(&["user", "add", "--help"], None);
    for option in [
        "--key ",
        "--key-file",
        "--authorized-keys",
        "--password",
        "--folder",
    ] {
        assert!(add.contains(option), "{option}: {add}");
    }
    assert!(!add.contains("--listen"), "{add}");

    let alone = run(&["user"], None);
    assert!(!alone.status.success());
    assert!(
        text(&alone.stderr).contains("add"),
        "{}",
        text(&alone.stderr)
    );
}
