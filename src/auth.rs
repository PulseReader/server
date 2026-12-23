use std::{
    collections::HashMap,
    fs,
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use log::warn;
use russh::keys::{Algorithm, PublicKey, ssh_key::AuthorizedKeys};
use tokio::sync::Semaphore;

use crate::{UserConfig, files::Roots, sftp::Handles};

const MOST_FAILURES: u32 = 10;
const FORGET_AFTER: Duration = Duration::from_secs(600);
const PASSWORD_CHECKS_AT_ONCE: usize = 2;

pub fn hash_password(password: &str) -> Result<String> {
    ensure!(password.len() >= 12, "use at least 12 characters");
    Ok(Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|error| anyhow::anyhow!("couldn't hash the password: {error}"))?
        .to_string())
}

fn matches(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|hash| {
        Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .is_ok()
    })
}

pub(crate) struct User {
    config: UserConfig,
    pub(crate) roots: Arc<Roots>,
    pub(crate) handles: Handles,
    inline_keys: String,
}

pub(crate) struct Users {
    users: HashMap<String, Arc<User>>,
    decoy: String,
    checks: Semaphore,
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

impl Users {
    pub(crate) fn new(users: impl IntoIterator<Item = (UserConfig, Arc<Roots>)>) -> Result<Self> {
        let all_handles = Handles::shared();
        Ok(Self {
            users: users
                .into_iter()
                .map(|(config, roots)| {
                    let inline_keys = config.keys.join("\n");
                    let user = User {
                        config,
                        roots,
                        handles: all_handles.for_one_user(),
                        inline_keys,
                    };
                    (user.config.name.clone(), Arc::new(user))
                })
                .collect(),
            decoy: hash_password("nobody has this password")?,
            checks: Semaphore::new(PASSWORD_CHECKS_AT_ONCE),
            failures: Mutex::default(),
        })
    }

    pub(crate) fn any_passwords(&self) -> bool {
        self.users
            .values()
            .any(|user| user.config.password_hash.is_some())
    }

    pub(crate) async fn by_key(
        &self,
        name: &str,
        key: &PublicKey,
        algorithm: &Algorithm,
    ) -> Option<Arc<User>> {
        if matches!(algorithm, Algorithm::Rsa { hash: None }) {
            return None;
        }
        let user = self.users.get(name)?.clone();
        if holds(&user.inline_keys, key) {
            return Some(user);
        }
        user.config.authorized_keys.as_ref()?;
        let key = key.clone();
        tokio::task::spawn_blocking(move || user.file_holds(&key).then_some(user))
            .await
            .ok()?
    }

    pub(crate) async fn by_password(
        &self,
        name: &str,
        password: &str,
        from: IpAddr,
    ) -> Option<Arc<User>> {
        // Count the attempt before checking it, so attempts sent at once can't all slip in
        // before the first failure is recorded.
        if !self.start_attempt(from) {
            warn!("{from} has failed too often and must wait before trying again");
            return None;
        }
        let user = self.users.get(name);
        let hash = user.and_then(|user| user.config.password_hash.clone());
        let known = hash.is_some();
        let hash = hash.unwrap_or_else(|| self.decoy.clone());
        let password = password.to_string();
        let _turn = self.checks.acquire().await.ok()?;
        let right = tokio::task::spawn_blocking(move || matches(&password, &hash))
            .await
            .unwrap_or(false);
        if known && right {
            // Give back only this attempt. Earlier failures from the address still count,
            // so knowing one password doesn't buy more guesses at another.
            self.succeeded(from);
            return user.cloned();
        }
        None
    }

    fn failures(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, (u32, Instant)>> {
        self.failures
            .lock()
            .unwrap_or_else(|broken| broken.into_inner())
    }

    /// Records an attempt as a failure until it proves right. Returns false when the
    /// address has failed too often to try again yet.
    fn start_attempt(&self, from: IpAddr) -> bool {
        let mut failures = self.failures();
        failures.retain(|_, (_, last)| last.elapsed() < FORGET_AFTER);
        let (count, last) = failures.entry(from).or_insert((0, Instant::now()));
        if *count >= MOST_FAILURES {
            return false;
        }
        *count += 1;
        *last = Instant::now();
        true
    }

    fn succeeded(&self, from: IpAddr) {
        if let Some((count, _)) = self.failures().get_mut(&from) {
            *count = count.saturating_sub(1);
        }
    }
}

/// The address that limits apply to: an IPv6 client usually holds a whole /64.
pub(crate) fn source(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !((1u128 << 64) - 1)).into()),
        v4 => v4,
    }
}

impl User {
    pub(crate) fn name(&self) -> &str {
        &self.config.name
    }

    fn file_holds(&self, key: &PublicKey) -> bool {
        let Some(path) = &self.config.authorized_keys else {
            return false;
        };
        match read_keys(path) {
            Ok(text) => holds(&text, key),
            Err(error) => {
                warn!("{}: {error:#}", self.config.name);
                false
            }
        }
    }
}

fn read_keys(path: &Path) -> Result<String> {
    let shown = path.display();
    let mode = fs::metadata(path)
        .with_context(|| format!("couldn't read {shown}"))?
        .permissions()
        .mode();
    ensure!(
        mode & 0o022 == 0,
        "{shown} can be changed by other users, so it isn't used. Fix it with: chmod go-w {shown}"
    );
    fs::read_to_string(path).with_context(|| format!("couldn't read {shown}"))
}

fn holds(text: &str, key: &PublicKey) -> bool {
    AuthorizedKeys::new(text).any(|entry| match entry {
        Ok(entry) if !entry.config_opts().is_empty() => {
            warn!("skipped a key with options, which pulse-server doesn't support");
            false
        }
        Ok(entry) => entry.public_key().key_data() == key.key_data(),
        Err(error) => {
            warn!("skipped a line that isn't a key: {error}");
            false
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{PrivateKey, key::safe_rng};

    #[test]
    fn keys_with_restrictions_are_not_treated_as_unrestricted() {
        let key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
        let line = key.public_key().to_openssh().unwrap();
        assert!(holds(
            &format!("# laptop\n\nnot a key\n{line} me@laptop"),
            key.public_key()
        ));
        assert!(!holds(
            &format!("from=\"10.0.0.1\" {line}"),
            key.public_key()
        ));
        let other = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
        assert!(!holds(&line, other.public_key()));
    }

    fn users_with_passwords() -> Users {
        let user = |name: &str, password: &str| {
            let config: UserConfig = toml::from_str(&format!(
                "name = {name:?}\npassword_hash = {:?}",
                hash_password(password).unwrap()
            ))
            .unwrap();
            (config, Arc::new(Roots::new(&[std::env::temp_dir()]).unwrap()))
        };
        Users::new([
            user("alice", "alice's long password"),
            user("support", "the shared support password"),
        ])
        .unwrap()
    }

    #[tokio::test]
    async fn signing_in_does_not_clear_failures_for_other_accounts() {
        let users = users_with_passwords();
        let from: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..MOST_FAILURES - 1 {
            assert!(users.by_password("alice", "wrong guess", from).await.is_none());
        }
        let support = "the shared support password";
        assert!(users.by_password("support", support, from).await.is_some());
        // Signing in as support gave back only its own attempt, so one more guess blocks.
        assert!(users.by_password("alice", "wrong guess", from).await.is_none());
        assert!(users.by_password("support", support, from).await.is_none());
        assert!(users.by_password("alice", "alice's long password", from).await.is_none());
        let elsewhere: IpAddr = "192.0.2.2".parse().unwrap();
        assert!(users.by_password("alice", "alice's long password", elsewhere).await.is_some());
    }

    #[tokio::test]
    async fn attempts_sent_at_once_count_toward_the_limit() {
        let users = users_with_passwords();
        let from: IpAddr = "192.0.2.1".parse().unwrap();
        let attempts = (0..3 * MOST_FAILURES).map(|_| users.by_password("alice", "wrong guess", from));
        futures::future::join_all(attempts).await;
        assert_eq!(users.failures().get(&from).unwrap().0, MOST_FAILURES);
    }

    #[test]
    fn ipv6_addresses_share_a_limit_per_64() {
        let one = source("2001:db8:1:2:aaaa::1".parse().unwrap());
        let two = source("2001:db8:1:2:bbbb::9".parse().unwrap());
        assert_eq!(one, two);
        assert_ne!(one, source("2001:db8:1:3::1".parse().unwrap()));
        assert_eq!(
            source("::ffff:192.0.2.1".parse().unwrap()),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn passwords_are_hashed_and_checked() {
        let hash = hash_password("correct horse battery").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(matches("correct horse battery", &hash));
        assert!(!matches("correct horse", &hash));
        assert!(hash_password("short").is_err());
    }
}
