use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    net::{IpAddr, SocketAddr},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use log::{debug, info, warn};
use pulse_core::INDEX_SERVICE;
use russh::{
    Channel, ChannelId, ChannelOpenFailure, MethodKind, MethodSet, Preferred, Pty, SshId, kex,
    keys::{Algorithm, HashAlg, PrivateKey, key::safe_rng, load_secret_key, ssh_key::LineEnding},
    server::{self, Auth, ChannelOpenHandle, Msg, PublicKeyOffer, Session, VerifiedPublicKey},
};
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout_at},
};

use crate::{
    Config,
    auth::{User, Users, source},
    files::Roots,
    follow,
    index::{self, Indexes},
    sftp::Sftp,
};

const SIGN_IN_WITHIN: Duration = Duration::from_secs(60);
const MOST_CHANNELS: usize = 8;
const MOST_WAITING_PER_SOURCE: usize = 4;

#[derive(Default)]
struct Waiting(Mutex<HashMap<IpAddr, usize>>);

impl Waiting {
    fn counts(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.0.lock().unwrap_or_else(|broken| broken.into_inner())
    }

    fn join(self: &Arc<Self>, ip: IpAddr) -> Option<WaitingPlace> {
        let from = source(ip);
        let mut counts = self.counts();
        let count = counts.entry(from).or_default();
        if *count >= MOST_WAITING_PER_SOURCE {
            return None;
        }
        *count += 1;
        Some(WaitingPlace {
            waiting: self.clone(),
            from,
        })
    }
}

struct WaitingPlace {
    waiting: Arc<Waiting>,
    from: IpAddr,
}

impl Drop for WaitingPlace {
    fn drop(&mut self) {
        let mut counts = self.waiting.counts();
        if let Some(count) = counts.get_mut(&self.from) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.from);
            }
        }
    }
}

pub fn host_key(path: &Path) -> Result<PrivateKey> {
    let shown = path.display();
    match fs::metadata(path) {
        Ok(found) => {
            ensure!(
                found.permissions().mode() & 0o077 == 0,
                "other users can read the host key. Fix it with: chmod 600 {shown}"
            );
            load_secret_key(path, None).with_context(|| format!("couldn't read {shown}"))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519)?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .with_context(|| format!("couldn't create a host key at {shown}"))?;
            file.write_all(key.to_openssh(LineEnding::LF)?.as_bytes())?;
            file.sync_all()?;
            info!("made a new host key at {shown}");
            Ok(key)
        }
        Err(error) => Err(error).with_context(|| format!("couldn't read {shown}")),
    }
}

fn preferred() -> Preferred {
    let mut preferred = Preferred::default();
    preferred.kex.to_mut().extend([
        kex::ECDH_SHA2_NISTP256,
        kex::ECDH_SHA2_NISTP384,
        kex::ECDH_SHA2_NISTP521,
    ]);
    preferred
}

pub struct Server {
    listener: TcpListener,
    ssh: Arc<server::Config>,
    users: Arc<Users>,
    room: Arc<Semaphore>,
    waiting: Arc<Waiting>,
    indexes: Arc<Indexes>,
}

impl Server {
    pub async fn bind(config: &Config) -> Result<Self> {
        config.check()?;
        let key = host_key(&config.host_key)?;
        let shared = Arc::new(Roots::new(&config.paths)?);
        let users = config
            .users
            .iter()
            .map(|user| {
                let roots = match &user.paths {
                    Some(paths) => Arc::new(Roots::new(paths)?),
                    None => shared.clone(),
                };
                let folders: Vec<_> = roots
                    .shown()
                    .map(|path| path.display().to_string())
                    .collect();
                info!("{} can read {}", user.name, folders.join(", "));
                Ok((user.clone(), roots))
            })
            .collect::<Result<Vec<_>>>()?;
        let users = Users::new(users)?;
        let mut methods = MethodSet::from(&[MethodKind::PublicKey][..]);
        if users.any_passwords() {
            methods.push(MethodKind::Password);
        }
        let listener = TcpListener::bind(&config.listen)
            .await
            .with_context(|| format!("couldn't listen on {}", config.listen))?;
        info!(
            "listening on {} with host key {}",
            listener.local_addr()?,
            key.public_key().fingerprint(HashAlg::Sha256)
        );
        Ok(Self {
            listener,
            ssh: Arc::new(server::Config {
                server_id: SshId::Standard(Cow::Borrowed("SSH-2.0-PulseServer")),
                methods,
                keys: vec![key],
                auth_rejection_time: Duration::from_secs(1),
                auth_rejection_time_initial: Some(Duration::ZERO),
                inactivity_timeout: Some(Duration::from_secs(3600)),
                keepalive_interval: Some(Duration::from_secs(30)),
                nodelay: true,
                preferred: preferred(),
                ..Default::default()
            }),
            users: Arc::new(users),
            room: Arc::new(Semaphore::new(config.max_connections)),
            waiting: Arc::default(),
            indexes: Arc::new(Indexes::new(config)),
        })
    }

    pub fn address(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    pub async fn run(self) -> Result<()> {
        let sweeping = Arc::downgrade(&self.indexes);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(index::SWEEP_EVERY).await;
                let Some(indexes) = sweeping.upgrade() else {
                    break;
                };
                indexes.sweep();
            }
        });
        loop {
            let (stream, peer) = match self.listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    warn!("couldn't accept a connection: {error}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            let Some(waiting) = self.waiting.join(peer.ip()) else {
                warn!("turned {peer} away: too many of its connections haven't signed in");
                continue;
            };
            let Ok(place) = self.room.clone().try_acquire_owned() else {
                warn!("turned {peer} away: too many connections");
                continue;
            };
            _ = stream.set_nodelay(true);
            let (ssh, users) = (self.ssh.clone(), self.users.clone());
            let indexes = self.indexes.clone();
            tokio::spawn(async move {
                let _place = place;
                let deadline = Instant::now() + SIGN_IN_WITHIN;
                let signed_in = Arc::new(AtomicBool::new(false));
                let connection = Connection {
                    users,
                    peer,
                    user: None,
                    signed_in: signed_in.clone(),
                    waiting: Some(waiting),
                    channels: HashMap::new(),
                    slots: Arc::new(Semaphore::new(MOST_CHANNELS)),
                    following: HashSet::new(),
                    indexes,
                };
                let started = timeout_at(deadline, server::start_stream(ssh, stream, connection));
                let (_handle, session) = match started.await {
                    Ok(Ok(started)) => started,
                    Ok(Err(error)) => return debug!("{peer}: {error:#}"),
                    Err(_) => return debug!("{peer} said nothing"),
                };
                tokio::pin!(session);
                let ended = match timeout_at(deadline, &mut session).await {
                    Ok(ended) => ended,
                    Err(_) if signed_in.load(Ordering::Relaxed) => session.await,
                    Err(_) => return info!("{peer} took too long to sign in"),
                };
                match ended {
                    Ok(()) => info!("{peer} disconnected"),
                    Err(error) => info!("{peer} disconnected: {error:#}"),
                }
            });
        }
    }
}

struct Connection {
    users: Arc<Users>,
    peer: SocketAddr,
    user: Option<Arc<User>>,
    signed_in: Arc<AtomicBool>,
    waiting: Option<WaitingPlace>,
    channels: HashMap<ChannelId, (Channel<Msg>, OwnedSemaphorePermit)>,
    slots: Arc<Semaphore>,
    following: HashSet<ChannelId>,
    indexes: Arc<Indexes>,
}

impl Connection {
    fn answer(&mut self, name: &str, user: Option<Arc<User>>, how: &str) -> Auth {
        match user {
            Some(user) => {
                info!("{name} signed in from {} with {how}", self.peer);
                self.user = Some(user);
                self.signed_in.store(true, Ordering::Relaxed);
                self.waiting = None;
                Auth::Accept
            }
            None => {
                warn!("refused {name:?} from {} with {how}", self.peer);
                Auth::reject()
            }
        }
    }
}

fn refuse(session: &mut Session, channel: ChannelId) -> Result<()> {
    session.channel_failure(channel)?;
    Ok(())
}

fn refuse_and_close(session: &mut Session, channel: ChannelId) -> Result<()> {
    refuse(session, channel)?;
    session.close(channel)?;
    Ok(())
}

impl server::Handler for Connection {
    type Error = anyhow::Error;

    async fn auth_publickey_offered(
        &mut self,
        name: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth> {
        let known = (self.users)
            .by_key(name, offer.public_key, offer.algorithm)
            .await;
        Ok(if known.is_some() {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(&mut self, name: &str, key: VerifiedPublicKey<'_>) -> Result<Auth> {
        let user = self.users.by_key(name, key.public_key, key.algorithm).await;
        let how = format!("key {}", key.public_key.fingerprint(HashAlg::Sha256));
        Ok(self.answer(name, user, &how))
    }

    async fn auth_password(&mut self, name: &str, password: &str) -> Result<Auth> {
        let user = self.users.by_password(name, password, self.peer.ip()).await;
        Ok(self.answer(name, user, "a password"))
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<()> {
        match self.slots.clone().try_acquire_owned() {
            Ok(slot) => {
                self.channels.insert(channel.id(), (channel, slot));
                reply.accept().await;
            }
            Err(_) => reply.reject(ChannelOpenFailure::ResourceShortage).await,
        }
        Ok(())
    }

    async fn channel_close(&mut self, channel: ChannelId, _: &mut Session) -> Result<()> {
        self.channels.remove(&channel);
        self.following.remove(&channel);
        Ok(())
    }

    async fn channel_eof(&mut self, channel: ChannelId, session: &mut Session) -> Result<()> {
        // `ssh -n host follow ...` ends its input at once, but still wants the stream.
        if !self.following.contains(&channel) {
            session.close(channel)?;
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<()> {
        let known = name == "sftp" || name == INDEX_SERVICE;
        let Some(user) = self.user.clone().filter(|_| known) else {
            return refuse(session, id);
        };
        let Some((channel, slot)) = self.channels.remove(&id) else {
            return refuse(session, id);
        };
        session.channel_success(id)?;
        if name == INDEX_SERVICE {
            let (indexes, roots) = (self.indexes.clone(), user.roots.clone());
            let (name, peer) = (user.name().to_owned(), self.peer);
            tokio::spawn(async move {
                let _slot = slot;
                index::serve(channel.into_stream(), indexes, roots, name, peer).await;
            });
            return Ok(());
        }
        let sftp = Sftp::new(
            user.roots.clone(),
            user.name().to_owned(),
            user.handles.clone(),
            self.peer,
            slot,
        );
        russh_sftp::server::run(channel.into_stream(), sftp).await;
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<()> {
        refuse_and_close(session, channel)
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<()> {
        let (Some(parsed), Some(user)) = (follow::parse(command), &self.user) else {
            return refuse_and_close(session, id);
        };
        let (roots, name, peer) = (user.roots.clone(), user.name().to_owned(), self.peer);
        let Some((channel, slot)) = self.channels.remove(&id) else {
            return refuse(session, id);
        };
        session.channel_success(id)?;
        self.following.insert(id);
        tokio::spawn(async move {
            let _slot = slot;
            match parsed {
                Ok(asked) => follow::run(channel, roots, asked, name, peer).await,
                Err((text, code)) => follow::reply(channel, text, code).await,
            }
        });
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<()> {
        refuse(session, channel)
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        _: &str,
        session: &mut Session,
    ) -> Result<()> {
        refuse(session, channel)
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _: bool,
        _: &str,
        _: &str,
        _: u32,
        session: &mut Session,
    ) -> Result<()> {
        refuse(session, channel)
    }
}
