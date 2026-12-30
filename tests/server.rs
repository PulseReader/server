use std::{
    fs,
    io::Write,
    net::SocketAddr,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use anyhow::Result;
use pulse_core::{
    Asked, Filter, INDEX_SERVICE, INDEX_VERSION, IndexRequest, LevelSet, PRESENT, Piece, SHOWN,
    Selection, ToApp, ToServer,
};
use pulse_server::{Config, Server, UserConfig, hash_password};
use russh::{
    ChannelMsg, client,
    keys::{
        Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg,
        agent::{client::AgentClient, server::Agent},
        key::safe_rng,
        ssh_key::LineEnding,
    },
};
use russh_sftp::{
    client::{RawSftpSession, error::Error as SftpError},
    protocol::{FileAttributes, OpenFlags, SftpHandle, StatusCode},
};

const PASSWORD: &str = "correct horse battery";

struct Trust;

impl client::Handler for Trust {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, _: &russh::keys::PublicKeyOrCertificate) -> Result<bool> {
        Ok(true)
    }
}

struct Setup {
    dir: PathBuf,
    logs: PathBuf,
    key: Arc<PrivateKey>,
    address: SocketAddr,
}

impl Drop for Setup {
    fn drop(&mut self) {
        _ = fs::remove_dir_all(&self.dir);
    }
}

fn new_key(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut safe_rng(), algorithm).unwrap()
}

fn folder() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pulse-server-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

async fn start() -> Setup {
    start_with(new_key(Algorithm::Ed25519), |_| {}).await
}

async fn start_with(key: PrivateKey, change: impl FnOnce(&mut Config)) -> Setup {
    let dir = folder();
    let logs = dir.join("log");
    fs::create_dir_all(logs.join("nginx")).unwrap();
    fs::create_dir_all(dir.join("log-private")).unwrap();
    fs::write(logs.join("app.log"), "one\ntwo\nthree\n").unwrap();
    fs::write(logs.join("app.log.1"), "zero\n").unwrap();
    fs::write(logs.join("nginx/access.log"), "GET /\n").unwrap();
    fs::write(dir.join("secret"), "secret").unwrap();
    fs::write(dir.join("log-private/secret"), "secret").unwrap();
    let keys = dir.join("authorized_keys");
    fs::write(&keys, key.public_key().to_openssh().unwrap()).unwrap();
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o644)).unwrap();
    let user = |name: &str| UserConfig {
        name: name.into(),
        keys: vec![],
        authorized_keys: None,
        password_hash: None,
        paths: None,
    };
    let mut config = Config {
        listen: "127.0.0.1:0".into(),
        host_key: dir.join("host_key"),
        paths: vec![logs.clone()],
        max_connections: 8,
        index_below_load: u8::MAX,
        index_memory_mb: 64,
        index_keep_minutes: 10,
        users: vec![
            UserConfig {
                authorized_keys: Some(keys),
                ..user("keys")
            },
            UserConfig {
                password_hash: Some(hash_password(PASSWORD).unwrap()),
                ..user("words")
            },
            UserConfig {
                keys: vec![key.public_key().to_openssh().unwrap()],
                paths: Some(vec![logs.join("nginx")]),
                ..user("web")
            },
        ],
    };
    change(&mut config);
    let server = Server::bind(&config).await.unwrap();
    let address = server.address().unwrap();
    tokio::spawn(server.run());
    Setup {
        dir,
        logs,
        key: Arc::new(key),
        address,
    }
}

type Session = client::Handle<Trust>;

impl Setup {
    async fn connect(&self) -> Session {
        client::connect(Arc::default(), self.address, Trust)
            .await
            .unwrap()
    }

    async fn sign_in(&self, name: &str, key: &Arc<PrivateKey>) -> Option<Session> {
        let mut session = self.connect().await;
        let hash = key.algorithm().is_rsa().then_some(HashAlg::Sha256);
        session
            .authenticate_publickey(name, PrivateKeyWithHashAlg::new(key.clone(), hash))
            .await
            .unwrap()
            .success()
            .then_some(session)
    }

    async fn session(&self) -> Session {
        self.sign_in("keys", &self.key).await.unwrap()
    }

    async fn sftp(&self) -> (Session, RawSftpSession) {
        let session = self.session().await;
        let sftp = open_sftp(&session).await;
        (session, sftp)
    }

    fn path(&self, name: &str) -> String {
        self.logs.join(name).display().to_string()
    }
}

async fn open_sftp(session: &Session) -> RawSftpSession {
    let channel = session.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    let sftp = RawSftpSession::new(channel.into_stream());
    sftp.init().await.unwrap();
    sftp
}

async fn open_read(sftp: &RawSftpSession, path: &str) -> Result<SftpHandle, SftpError> {
    Ok(sftp
        .open(path, OpenFlags::READ, FileAttributes::empty())
        .await?
        .handle)
}

async fn read(sftp: &RawSftpSession, path: &str, offset: u64) -> Result<Vec<u8>, SftpError> {
    let handle = open_read(sftp, path).await?;
    let data = sftp.read(handle.clone(), offset, 1000).await;
    sftp.close(handle).await?;
    Ok(data?.data)
}

async fn names(sftp: &RawSftpSession, path: &str) -> Vec<String> {
    let handle = sftp.opendir(path).await.unwrap().handle;
    let mut names = Vec::new();
    while let Ok(found) = sftp.readdir(handle.clone()).await {
        names.extend(found.files.iter().map(|file| file.filename.to_string()));
    }
    names.sort();
    names
}

#[track_caller]
fn assert_code<T>(result: Result<T, SftpError>, wanted: StatusCode) {
    match result {
        Ok(_) => panic!("allowed, wanted {wanted:?}"),
        Err(SftpError::Status(status)) => assert_eq!(status.status_code, wanted),
        Err(error) => panic!("{error}, wanted {wanted:?}"),
    }
}

#[tokio::test]
async fn a_key_file_signs_in() {
    let setup = start().await;
    assert!(setup.sign_in("keys", &setup.key).await.is_some());
    let stranger = Arc::new(new_key(Algorithm::Ed25519));
    assert!(setup.sign_in("keys", &stranger).await.is_none());
    assert!(setup.sign_in("words", &setup.key).await.is_none());
    assert!(setup.sign_in("root", &setup.key).await.is_none());
}

#[tokio::test]
async fn an_rsa_key_signs_in_but_not_with_sha1() {
    let key = new_key(Algorithm::Rsa { hash: None });
    let setup = start_with(key, |_| {}).await;
    assert!(setup.sign_in("keys", &setup.key).await.is_some());
    let mut session = setup.connect().await;
    let sha1 = PrivateKeyWithHashAlg::new(setup.key.clone(), None);
    let result = session.authenticate_publickey("keys", sha1).await;
    assert!(!result.is_ok_and(|result| result.success()));
}

#[derive(Clone)]
struct Willing;

impl Agent for Willing {}

#[tokio::test]
async fn an_ssh_agent_signs_in() {
    let setup = start().await;
    let socket = setup.dir.join("agent");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let incoming = futures::stream::unfold(listener, |listener| async {
        let stream = listener.accept().await.map(|(stream, _)| stream);
        Some((stream, listener))
    });
    tokio::spawn(russh::keys::agent::server::serve(
        Box::pin(incoming),
        Willing,
    ));
    let mut agent = AgentClient::connect_uds(&socket).await.unwrap();
    agent.add_identity(&setup.key, &[]).await.unwrap();
    let held = agent.request_identities().await.unwrap();
    assert_eq!(held.len(), 1);
    let mut session = setup.connect().await;
    let result = session
        .authenticate_publickey_with("keys", held[0].public_key().into_owned(), None, &mut agent)
        .await
        .unwrap();
    assert!(result.success());
    let sftp = open_sftp(&session).await;
    assert_eq!(
        read(&sftp, &setup.path("app.log"), 0).await.unwrap(),
        b"one\ntwo\nthree\n"
    );
}

#[tokio::test]
async fn a_password_signs_in() {
    let setup = start().await;
    for (name, password, works) in [
        ("words", PASSWORD, true),
        ("words", "wrong", false),
        ("words", "", false),
        ("keys", PASSWORD, false),
        ("keys", "", false),
        ("nobody", PASSWORD, false),
        ("nobody", "nobody has this password", false),
    ] {
        let mut session = setup.connect().await;
        let result = session.authenticate_password(name, password).await.unwrap();
        assert_eq!(result.success(), works, "{name} {password}");
    }
}

#[tokio::test]
async fn guessing_passwords_gets_blocked() {
    let setup = start().await;
    let guesses = (0..10).map(|_| async {
        let mut session = setup.connect().await;
        session
            .authenticate_password("words", "wrong")
            .await
            .unwrap()
    });
    for guess in guesses {
        assert!(!guess.await.success());
    }
    let mut session = setup.connect().await;
    let result = session
        .authenticate_password("words", PASSWORD)
        .await
        .unwrap();
    assert!(!result.success());
    assert!(setup.sign_in("keys", &setup.key).await.is_some());
}

#[tokio::test]
async fn passwords_are_not_offered_when_nobody_has_one() {
    let setup = start_with(new_key(Algorithm::Ed25519), |config| {
        config.users.retain(|user| user.name != "words");
    })
    .await;
    let mut session = setup.connect().await;
    let result = session.authenticate_none("keys").await.unwrap();
    let client::AuthResult::Failure {
        remaining_methods, ..
    } = result
    else {
        panic!("signed in with nothing");
    };
    assert_eq!(
        remaining_methods.iter().collect::<Vec<_>>(),
        [&russh::MethodKind::PublicKey]
    );
}

#[tokio::test]
async fn an_unsafe_authorized_keys_file_is_ignored() {
    let setup = start().await;
    let keys = setup.dir.join("authorized_keys");
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(setup.sign_in("keys", &setup.key).await.is_none());
}

#[tokio::test]
async fn removing_a_key_works_without_a_restart() {
    let setup = start().await;
    fs::write(setup.dir.join("authorized_keys"), "").unwrap();
    assert!(setup.sign_in("keys", &setup.key).await.is_none());
}

#[tokio::test]
async fn logs_can_be_listed_read_and_followed() {
    let setup = start().await;
    let (_session, sftp) = setup.sftp().await;
    let home = sftp.realpath(".").await.unwrap().files[0]
        .filename
        .to_string();
    assert_eq!(Path::new(&home), setup.logs);
    assert_eq!(names(&sftp, &home).await, ["app.log", "app.log.1", "nginx"]);

    let path = setup.path("app.log");
    let handle = open_read(&sftp, &path).await.unwrap();
    assert_eq!(sftp.read(handle.clone(), 4, 3).await.unwrap().data, b"two");
    assert_code(sftp.read(handle.clone(), 14, 100).await, StatusCode::Eof);
    append(Path::new(&path), "four\n");
    assert_eq!(
        sftp.fstat(handle.clone()).await.unwrap().attrs.size,
        Some(19)
    );
    assert_eq!(
        sftp.read(handle.clone(), 14, 100).await.unwrap().data,
        b"four\n"
    );

    fs::rename(&path, setup.path("app.log.2")).unwrap();
    fs::write(&path, "new\n").unwrap();
    assert_eq!(sftp.fstat(handle).await.unwrap().attrs.size, Some(19));
    assert_eq!(sftp.stat(path.as_str()).await.unwrap().attrs.size, Some(4));
    assert_eq!(read(&sftp, &path, 0).await.unwrap(), b"new\n");
}

#[tokio::test]
async fn a_large_folder_and_file_arrive_whole() {
    let setup = start().await;
    let many = setup.logs.join("many");
    fs::create_dir(&many).unwrap();
    for ix in 0..1234 {
        fs::write(many.join(format!("{ix}.log")), "").unwrap();
    }
    let big: Vec<u8> = (0..3_000_000u32).map(|ix| (ix * 7 / 5) as u8).collect();
    fs::write(setup.logs.join("big.log"), &big).unwrap();
    let (_session, sftp) = setup.sftp().await;
    assert_eq!(names(&sftp, &setup.path("many")).await.len(), 1234);
    let handle = open_read(&sftp, &setup.path("big.log")).await.unwrap();
    let mut got = Vec::new();
    while let Ok(data) = sftp.read(handle.clone(), got.len() as u64, 200_000).await {
        got.extend(data.data);
    }
    assert!(got == big);
}

#[tokio::test]
async fn nothing_outside_the_folder_can_be_reached() {
    let setup = start().await;
    let secret = setup.dir.join("secret");
    symlink(&secret, setup.logs.join("link")).unwrap();
    symlink(&setup.dir, setup.logs.join("up")).unwrap();
    symlink("app.log", setup.logs.join("current")).unwrap();
    symlink("loop", setup.logs.join("loop")).unwrap();
    let (_session, sftp) = setup.sftp().await;
    for path in [
        "/etc/passwd".to_string(),
        "/".into(),
        "/proc/self/environ".into(),
        "../secret".into(),
        "nginx/../../secret".into(),
        secret.display().to_string(),
        setup.dir.join("log-private/secret").display().to_string(),
        setup.dir.join("host_key").display().to_string(),
        setup.path("../secret"),
        setup.path("link"),
        setup.path("up/secret"),
        setup.path("up"),
        setup.path("loop"),
    ] {
        let denied = StatusCode::PermissionDenied;
        assert_code(read(&sftp, &path, 0).await, denied);
        assert_code(sftp.stat(path.as_str()).await, denied);
        assert_code(sftp.opendir(path.as_str()).await, denied);
    }
    assert_code(
        sftp.lstat(setup.path("up/secret")).await,
        StatusCode::PermissionDenied,
    );
    let link = sftp.readlink(setup.path("link")).await.unwrap();
    assert_eq!(Path::new(&link.files[0].filename), secret);
    assert_code(
        sftp.readlink(setup.path("up/link")).await,
        StatusCode::PermissionDenied,
    );
    assert_code(read(&sftp, "missing.log", 0).await, StatusCode::NoSuchFile);
    assert_code(
        read(&sftp, "app.log\0.txt", 0).await,
        StatusCode::NoSuchFile,
    );
    assert_eq!(
        read(&sftp, "current", 0).await.unwrap(),
        b"one\ntwo\nthree\n"
    );
    assert_eq!(
        read(&sftp, "nginx/../app.log", 4).await.unwrap(),
        b"two\nthree\n"
    );
}

#[tokio::test]
async fn swapping_a_folder_for_a_link_never_leaks() {
    let setup = start().await;
    let real = setup.logs.join("nginx");
    let aside = setup.logs.join("aside");
    let outside = setup.dir.join("log-private");
    fs::write(outside.join("access.log"), "secret").unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let swapping = {
        let (stop, real, aside) = (stop.clone(), real.clone(), aside.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                fs::rename(&real, &aside).unwrap();
                symlink(&outside, &real).unwrap();
                fs::remove_file(&real).unwrap();
                fs::rename(&aside, &real).unwrap();
            }
        })
    };
    let (_session, sftp) = setup.sftp().await;
    let path = setup.path("nginx/access.log");
    let (mut read_ok, started) = (0, Instant::now());
    while started.elapsed() < Duration::from_secs(3) {
        if let Ok(data) = read(&sftp, &path, 0).await {
            assert_eq!(data, b"GET /\n");
            read_ok += 1;
        }
    }
    stop.store(true, Ordering::Relaxed);
    swapping.join().unwrap();
    assert!(read_ok > 0);
}

#[tokio::test]
async fn pipes_do_not_hang_the_server() {
    let setup = start().await;
    let pipe = setup.logs.join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    let (_session, sftp) = setup.sftp().await;
    assert_code(read(&sftp, "pipe", 0).await, StatusCode::PermissionDenied);
}

#[tokio::test]
async fn nothing_can_be_changed() {
    let setup = start().await;
    let (_session, sftp) = setup.sftp().await;
    let denied = StatusCode::PermissionDenied;
    let empty = FileAttributes::empty;
    let file = setup.path("app.log");
    let new = setup.path("new.log");
    for flags in [
        OpenFlags::WRITE,
        OpenFlags::READ | OpenFlags::WRITE,
        OpenFlags::READ | OpenFlags::APPEND,
        OpenFlags::READ | OpenFlags::CREATE,
        OpenFlags::READ | OpenFlags::TRUNCATE,
        OpenFlags::empty(),
    ] {
        assert_code(sftp.open(file.as_str(), flags, empty()).await, denied);
        assert_code(sftp.open(new.as_str(), flags, empty()).await, denied);
    }
    let handle = open_read(&sftp, &file).await.unwrap();
    assert_code(sftp.write(handle.clone(), 0, b"x".to_vec()).await, denied);
    assert_code(sftp.fsetstat(handle, empty()).await, denied);
    assert_code(sftp.setstat(file.as_str(), empty()).await, denied);
    assert_code(sftp.remove(file.as_str()).await, denied);
    assert_code(sftp.mkdir(new.as_str(), empty()).await, denied);
    assert_code(sftp.rmdir(setup.path("nginx")).await, denied);
    assert_code(sftp.rename(file.as_str(), new.as_str()).await, denied);
    assert_code(sftp.symlink(new.as_str(), file.as_str()).await, denied);
    let unsupported = StatusCode::OpUnsupported;
    assert_code(
        sftp.hardlink(file.as_str(), new.as_str()).await,
        unsupported,
    );
    assert_code(
        sftp.posix_rename(file.as_str(), new.as_str()).await,
        unsupported,
    );
    assert_eq!(fs::read(&file).unwrap(), b"one\ntwo\nthree\n");
    assert_eq!(fs::read_dir(&setup.logs).unwrap().count(), 3);
}

#[tokio::test]
async fn only_file_access_is_offered() {
    let setup = start().await;
    let session = setup.session().await;

    for ask in ["exec", "shell", "pty", "env", "subsystem"] {
        let mut channel = session.channel_open_session().await.unwrap();
        match ask {
            "exec" => channel.exec(true, "id").await,
            "shell" => channel.request_shell(true).await,
            "pty" => channel.request_pty(true, "xterm", 80, 24, 0, 0, &[]).await,
            "env" => channel.set_env(true, "LD_PRELOAD", "x").await,
            _ => channel.request_subsystem(true, "netconf").await,
        }
        .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), channel.wait()).await;
        assert!(
            matches!(answer, Ok(Some(ChannelMsg::Failure))),
            "{ask}: {answer:?}"
        );
    }
    let direct = session.channel_open_direct_tcpip("127.0.0.1", 80, "127.0.0.1", 1);
    assert!(direct.await.is_err());
    assert!(
        session
            .channel_open_direct_streamlocal("/run/x")
            .await
            .is_err()
    );
    assert!(session.tcpip_forward("127.0.0.1", 0).await.is_err());
    assert!(session.streamlocal_forward("/tmp/x").await.is_err());
    let sftp = open_sftp(&session).await;
    assert_eq!(names(&sftp, ".").await.len(), 3);
}

#[tokio::test]
async fn nothing_works_before_signing_in() {
    let setup = start().await;
    let session = setup.connect().await;
    let opened = tokio::time::timeout(Duration::from_secs(5), session.channel_open_session()).await;
    assert!(!matches!(opened, Ok(Ok(_))));
}

#[tokio::test]
async fn each_user_can_have_their_own_folders() {
    let setup = start().await;
    let session = setup.sign_in("web", &setup.key).await.unwrap();
    let sftp = open_sftp(&session).await;
    assert_eq!(names(&sftp, ".").await, ["access.log"]);
    let denied = StatusCode::PermissionDenied;
    assert_code(read(&sftp, &setup.path("app.log"), 0).await, denied);
}

#[tokio::test]
async fn a_folder_that_is_a_link_is_shown_by_the_name_in_the_settings() {
    let setup = start_with(new_key(Algorithm::Ed25519), |config| {
        let link = config.paths[0].with_file_name("link-to-log");
        symlink(&config.paths[0], &link).unwrap();
        config.paths = vec![link];
    })
    .await;
    let (_session, sftp) = setup.sftp().await;
    let link = setup.dir.join("link-to-log");
    let home = sftp.realpath(".").await.unwrap().files[0]
        .filename
        .to_string();
    assert_eq!(Path::new(&home), link);
    assert_eq!(names(&sftp, &home).await.len(), 3);
    let file = link.join("app.log").display().to_string();
    assert_eq!(read(&sftp, &file, 0).await.unwrap(), b"one\ntwo\nthree\n");
}

#[tokio::test]
async fn too_many_open_files_are_refused() {
    let setup = start().await;
    let (_session, sftp) = setup.sftp().await;
    let mut opened = 0;
    while sftp
        .open("app.log", OpenFlags::READ, FileAttributes::empty())
        .await
        .is_ok()
    {
        opened += 1;
        assert!(opened <= 128);
    }
    assert_eq!(opened, 128);
}

#[tokio::test]
async fn too_many_connections_are_turned_away() {
    let setup = start_with(new_key(Algorithm::Ed25519), |config| {
        config.max_connections = 1;
    })
    .await;
    let first = setup.sign_in("keys", &setup.key).await.unwrap();
    let second = client::connect(Arc::default(), setup.address, Trust).await;
    assert!(second.is_err());
    drop(first);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(setup.sign_in("keys", &setup.key).await.is_some());
}

#[test]
fn the_host_key_is_kept_and_protected() {
    let dir = folder();
    let path = dir.join("host_key");
    let first = pulse_server::host_key(&path).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let second = pulse_server::host_key(&path).unwrap();
    assert_eq!(first.public_key(), second.public_key());
    assert!(second.to_openssh(LineEnding::LF).is_ok());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(pulse_server::host_key(&path).is_err());
    fs::remove_dir_all(dir).unwrap();
}

struct Command {
    channel: russh::Channel<client::Msg>,
    out: Vec<u8>,
    err: Vec<u8>,
    status: Option<u32>,
}

impl Command {
    async fn start(session: &Session, command: &str) -> Command {
        let channel = session.channel_open_session().await.unwrap();
        channel.exec(true, command).await.unwrap();
        Command {
            channel,
            out: Vec::new(),
            err: Vec::new(),
            status: None,
        }
    }

    async fn until(&mut self, done: impl Fn(&Command) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done(self) {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, self.channel.wait()).await {
                Ok(Some(ChannelMsg::Data { data })) => self.out.extend_from_slice(&data),
                Ok(Some(ChannelMsg::ExtendedData { data, ext: 1 })) => {
                    self.err.extend_from_slice(&data)
                }
                Ok(Some(ChannelMsg::ExitStatus { exit_status })) => self.status = Some(exit_status),
                Ok(Some(ChannelMsg::Close)) | Ok(None) => return,
                Ok(Some(_)) => {}
                Err(_) => panic!(
                    "timed out with out={:?} err={:?}",
                    String::from_utf8_lossy(&self.out),
                    String::from_utf8_lossy(&self.err)
                ),
            }
        }
    }

    async fn output(&mut self, wanted: &str) {
        self.until(|command| command.out.ends_with(wanted.as_bytes()))
            .await;
        assert!(
            self.out.ends_with(wanted.as_bytes()),
            "{:?}",
            String::from_utf8_lossy(&self.out)
        );
    }

    async fn ended(&mut self) -> u32 {
        self.until(|_| false).await;
        self.status.expect("no exit status")
    }
}

fn append(path: &Path, text: &str) {
    fs::OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}

#[tokio::test]
async fn a_log_can_be_streamed_as_it_grows() {
    let setup = start().await;
    let session = setup.session().await;
    let path = setup.logs.join("app.log");
    let mut follow = Command::start(&session, &format!("follow -n 2 {}", path.display())).await;
    follow.output("two\nthree\n").await;
    assert_eq!(follow.out, b"two\nthree\n");

    append(&path, "four\n");
    follow.output("three\nfour\n").await;
    append(&path, "five\nsix\n");
    follow.output("four\nfive\nsix\n").await;

    fs::rename(&path, setup.logs.join("app.log.2")).unwrap();
    append(&setup.logs.join("app.log.2"), "last old line\n");
    fs::write(&path, "new one\n").unwrap();
    follow.output("six\nlast old line\nnew one\n").await;
    assert!(String::from_utf8_lossy(&follow.err).contains("was replaced"));

    fs::write(&path, "").unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    append(&path, "after\n");
    follow.output("new one\nafter\n").await;
    assert!(String::from_utf8_lossy(&follow.err).contains("was truncated"));
}

#[tokio::test]
async fn streaming_can_carry_on_from_an_offset() {
    let setup = start().await;
    let session = setup.session().await;
    let path = setup.path("app.log");
    let mut follow = Command::start(&session, &format!("follow --offset 4 '{path}'")).await;
    follow.output("two\nthree\n").await;
    assert_eq!(follow.out, b"two\nthree\n");

    let mut nothing = Command::start(&session, &format!("follow -n 0 {path}")).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    append(&setup.logs.join("app.log"), "four\n");
    nothing.output("four\n").await;
    assert_eq!(nothing.out, b"four\n");
}

#[tokio::test]
async fn streaming_keeps_to_the_shared_folders() {
    let setup = start().await;
    let session = setup.session().await;
    let secret = setup.dir.join("secret");
    symlink(&secret, setup.logs.join("sneaky")).unwrap();
    for path in [
        secret.display().to_string(),
        format!("{}/../secret", setup.logs.display()),
        setup.path("sneaky"),
        setup.path("missing.log"),
        setup.path("nginx"),
    ] {
        let mut follow = Command::start(&session, &format!("follow {path}")).await;
        assert_eq!(follow.ended().await, 1, "{path}");
        assert!(follow.out.is_empty(), "{path}");
        assert!(!follow.err.is_empty(), "{path}");
    }

    let web = setup.sign_in("web", &setup.key).await.unwrap();
    let mut follow = Command::start(&web, &format!("follow {}", setup.path("app.log"))).await;
    assert_eq!(follow.ended().await, 1);
}

#[tokio::test]
async fn follow_explains_itself_and_its_mistakes() {
    let setup = start().await;
    let session = setup.session().await;
    let mut help = Command::start(&session, "follow --help").await;
    assert_eq!(help.ended().await, 0);
    assert!(String::from_utf8_lossy(&help.out).contains("--offset"));

    for wrong in ["follow", "follow --bogus x", "follow -n 1 --offset 2 x"] {
        let mut follow = Command::start(&session, wrong).await;
        assert_eq!(follow.ended().await, 2, "{wrong}");
        assert!(!follow.err.is_empty(), "{wrong}");
    }
}

#[tokio::test]
async fn streaming_goes_on_after_input_ends_and_stops_when_closed() {
    let setup = start().await;
    let session = setup.session().await;
    let path = setup.logs.join("app.log");
    let mut follow = Command::start(&session, &format!("follow -n 0 {}", path.display())).await;
    follow.channel.data(&b"ignored"[..]).await.unwrap();
    follow.channel.eof().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    append(&path, "four\n");
    follow.output("four\n").await;

    follow.channel.close().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut open = Vec::new();
    for _ in 0..8 {
        open.push(session.channel_open_session().await.unwrap());
    }
}

#[tokio::test]
async fn sftp_sessions_count_toward_the_channel_limit() {
    let setup = start().await;
    let session = setup.session().await;
    let mut open = Vec::new();
    for _ in 0..8 {
        open.push(open_sftp(&session).await);
    }
    assert!(session.channel_open_session().await.is_err());
    drop(open);
}

struct Indexing(russh::ChannelStream<client::Msg>);

impl Indexing {
    async fn open(session: &Session, path: &str, version: u32) -> Self {
        let channel = session.channel_open_session().await.unwrap();
        channel
            .request_subsystem(true, INDEX_SERVICE)
            .await
            .unwrap();
        let mut stream = channel.into_stream();
        let opening = ToServer::Open {
            version,
            path: path.into(),
            request: IndexRequest {
                format: "JSON lines".into(),
                pattern: String::new(),
                zone: 0,
                roles: Default::default(),
            },
        };
        stream.write_all(&opening.frame()).await.unwrap();
        Self(stream)
    }

    async fn next(&mut self) -> ToApp {
        let within = Duration::from_secs(30);
        let read = async {
            let length = self.0.read_u32_le().await.unwrap() as usize;
            let mut payload = vec![0; length];
            self.0.read_exact(&mut payload).await.unwrap();
            ToApp::read(&payload).unwrap()
        };
        tokio::time::timeout(within, read).await.unwrap()
    }

    async fn built(&mut self) -> (Vec<Piece>, u64) {
        assert!(matches!(self.next().await, ToApp::Opened { .. }));
        let mut pieces = Vec::new();
        loop {
            match self.next().await {
                ToApp::Piece(piece) => pieces.push(piece),
                ToApp::Built { end } => return (pieces, end),
                other => panic!("{other:?}"),
            }
        }
    }

    async fn ask(&mut self, id: u32, text: &str, hidden: &[&str]) -> Vec<u16> {
        let query = ToServer::Query {
            id,
            from: 0,
            query: Asked {
                filter: Filter {
                    text: text.into(),
                    match_case: false,
                    regex: false,
                    only_matches: false,
                    range: Selection::everything(i64::MIN),
                    hidden_files: Default::default(),
                    hidden_levels: hidden.iter().map(|level| level.to_string()).collect(),
                },
                levels: LevelSet::default(),
                fields: vec!["status".into()],
            },
        };
        self.0.write_all(&query.frame()).await.unwrap();
        let mut found = Vec::new();
        loop {
            match self.next().await {
                ToApp::Marks { id: of, marks, .. } if of == id => found.extend(marks),
                ToApp::Answered { id: of } if of == id => return found,
                other => panic!("{other:?}"),
            }
        }
    }
}

fn record(number: usize) -> String {
    let level = ["info", "debug", "error"][number % 3];
    let status = if number.is_multiple_of(10) { 500 } else { 200 };
    let second = number / 100;
    format!(
        "{{\"time\":\"2026-03-01T10:{:02}:{:02}Z\",\"level\":\"{level}\",\"message\":\"request {number}\",\"status\":{status}}}\n",
        second / 60,
        second % 60
    )
}

#[tokio::test]
async fn an_index_is_built_shared_searched_and_extended() {
    let setup = start().await;
    let path = setup.path("big.log");
    let text: String = (0..3000).map(record).collect();
    fs::write(&path, format!("{text}{{\"time\":\"2026")).unwrap();
    let session = setup.session().await;

    let mut first = Indexing::open(&session, &path, INDEX_VERSION).await;
    let (pieces, end) = first.built().await;
    assert_eq!(end, text.len() as u64);
    assert_eq!(pieces.iter().map(|p| p.block.count).sum::<usize>(), 3000);
    assert_eq!(pieces[0].block.from, 0);
    assert!(pieces.windows(2).all(|p| p[0].block.to == p[1].block.from));
    assert_eq!(pieces.iter().map(|p| p.listed.len()).sum::<usize>(), 1000);
    assert!(pieces[0].names.iter().any(|name| name == "status"));

    let marks = first.ask(1, "", &["Debug"]).await;
    assert_eq!(marks.len(), 3000);
    assert_eq!(marks.iter().filter(|m| *m & SHOWN != 0).count(), 2000);
    let marks = first.ask(2, "status=500", &[]).await;
    assert_eq!(marks.iter().filter(|m| *m & PRESENT != 0).count(), 300);
    let marks = first.ask(3, "status>200 level=error", &[]).await;
    assert_eq!(marks.iter().filter(|m| *m & PRESENT != 0).count(), 100);
    let marks = first.ask(4, "request 2999", &[]).await;
    assert_eq!(
        marks.iter().filter(|m| *m & pulse_core::HIT != 0).count(),
        1
    );

    let more = fs::read_to_string(&path).unwrap() + "-03-01T11:00:00Z\"}\n";
    fs::write(&path, more).unwrap();
    let mut second = Indexing::open(&session, &path, INDEX_VERSION).await;
    let (again, end) = second.built().await;
    assert_eq!(end, fs::metadata(&path).unwrap().len());
    assert_eq!(again[..pieces.len()], pieces[..]);
    assert_eq!(again.iter().map(|p| p.block.count).sum::<usize>(), 3001);

    fs::write(&path, (0..5).map(record).collect::<String>()).unwrap();
    let mut third = Indexing::open(&session, &path, INDEX_VERSION).await;
    let (fresh, _) = third.built().await;
    assert_eq!(fresh.iter().map(|p| p.block.count).sum::<usize>(), 5);
}

#[tokio::test]
async fn an_index_of_a_log_that_opens_without_times_is_searched() {
    let setup = start().await;
    let path = setup.path("late.log");
    let banner: String = (0..700).map(|n| format!("loading module {n}\n")).collect();
    let text = banner + &(0..1000).map(record).collect::<String>();
    fs::write(&path, text).unwrap();
    let session = setup.session().await;

    let mut index = Indexing::open(&session, &path, INDEX_VERSION).await;
    let (pieces, _) = index.built().await;
    assert_eq!(pieces.iter().map(|p| p.block.count).sum::<usize>(), 1700);
    let marks = index.ask(1, "loading module", &[]).await;
    assert_eq!(
        marks.iter().filter(|m| *m & pulse_core::HIT != 0).count(),
        700
    );
}

#[tokio::test]
async fn an_index_is_refused_outside_a_users_folders_when_busy_or_from_another_version() {
    let setup = start().await;
    fs::write(setup.path("app.log"), record(1)).unwrap();
    let web = setup.sign_in("web", &setup.key).await.unwrap();
    let mut outside = Indexing::open(&web, &setup.path("app.log"), INDEX_VERSION).await;
    assert!(matches!(
        outside.next().await,
        ToApp::Refused { busy: false, .. }
    ));
    let session = setup.session().await;
    let mut old = Indexing::open(&session, &setup.path("app.log"), INDEX_VERSION + 1).await;
    assert!(matches!(
        old.next().await,
        ToApp::Refused { busy: false, .. }
    ));

    let setup = start_with(new_key(Algorithm::Ed25519), |config| {
        config.index_below_load = 0;
    })
    .await;
    let session = setup.session().await;
    let mut refused = Indexing::open(&session, &setup.path("app.log"), INDEX_VERSION).await;
    assert!(matches!(
        refused.next().await,
        ToApp::Refused { busy: true, .. }
    ));
}
