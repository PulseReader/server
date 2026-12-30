use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use argon2::password_hash::phc::PasswordHash;
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_host_key")]
    pub host_key: PathBuf,
    #[serde(default = "default_paths")]
    pub paths: Vec<PathBuf>,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "default_below_load")]
    pub index_below_load: u8,
    #[serde(default = "default_index_memory")]
    pub index_memory_mb: usize,
    #[serde(default = "default_index_keep")]
    pub index_keep_minutes: u64,
    #[serde(default, rename = "user")]
    pub users: Vec<UserConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    pub name: String,
    #[serde(default)]
    pub keys: Vec<String>,
    pub authorized_keys: Option<PathBuf>,
    pub password_hash: Option<String>,
    pub paths: Option<Vec<PathBuf>>,
}

fn default_listen() -> String {
    "0.0.0.0:2222".into()
}

fn default_host_key() -> PathBuf {
    "/var/lib/pulse-server/host_key".into()
}

fn default_paths() -> Vec<PathBuf> {
    vec!["/var/log".into()]
}

fn default_connections() -> usize {
    64
}

fn default_below_load() -> u8 {
    50
}

fn default_index_memory() -> usize {
    64
}

fn default_index_keep() -> u64 {
    10
}

impl Config {
    pub fn read(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("couldn't read the settings in {}", path.display()))?;
        let config: Self = toml::from_str(&text)
            .with_context(|| format!("{} has a mistake in it", path.display()))?;
        config.check()?;
        Ok(config)
    }

    pub fn check(&self) -> Result<()> {
        ensure!(!self.users.is_empty(), "add at least one [[user]]");
        ensure!(
            self.max_connections > 0,
            "max_connections must be at least 1"
        );
        for (ix, user) in self.users.iter().enumerate() {
            let name = &user.name;
            ensure!(!name.is_empty(), "a [[user]] has no name");
            ensure!(
                self.users[..ix].iter().all(|other| other.name != *name),
                "{name} is listed twice"
            );
            ensure!(
                !user.keys.is_empty()
                    || user.authorized_keys.is_some()
                    || user.password_hash.is_some(),
                "{name} has no way to sign in: add keys, authorized_keys or password_hash"
            );
            if let Some(hash) = &user.password_hash {
                let hash = PasswordHash::new(hash)
                    .ok()
                    .filter(|hash| hash.algorithm.as_str() == "argon2id");
                ensure!(
                    hash.is_some(),
                    "{name}'s password_hash isn't valid. Make one with: pulse-server hash-password"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config> {
        let config: Config = toml::from_str(text)?;
        config.check()?;
        Ok(config)
    }

    #[test]
    fn the_defaults_share_var_log() {
        let config = parse("[[user]]\nname = 'deploy'\nauthorized_keys = '/keys'").unwrap();
        assert_eq!(config.paths, [PathBuf::from("/var/log")]);
        assert_eq!(config.listen, "0.0.0.0:2222");
    }

    #[test]
    fn mistakes_are_refused() {
        for text in [
            "",
            "[[user]]\nname = 'deploy'",
            "[[user]]\nname = 'deploy'\npassword_hash = 'hunter2'",
            "[[user]]\nname = 'deploy'\npassword = 'hunter2'",
            "[[user]]\nname = 'a'\nkeys = ['x']\n[[user]]\nname = 'a'\nkeys = ['x']",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
    }
}
