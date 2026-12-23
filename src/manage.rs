use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use log::warn;
use russh::keys::PublicKey;
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, value};

use crate::{Config, files::Roots};

#[derive(Debug, Default)]
pub struct NewUser {
    pub name: String,
    pub keys: Vec<String>,
    pub authorized_keys: Option<PathBuf>,
    pub password_hash: Option<String>,
    pub paths: Vec<PathBuf>,
}

pub fn public_key(line: &str) -> Result<String> {
    let line = line.trim();
    ensure!(
        !line.contains("PRIVATE KEY"),
        "that's a private key. Give the public key instead: the .pub file"
    );
    PublicKey::from_openssh(line).map_err(|_| {
        let start: String = line.chars().take(30).collect();
        anyhow!(
            "{start:?}... isn't a public key. It should look like: ssh-ed25519 AAAA... me@laptop \
             (keys with options such as from=\"...\" aren't supported)"
        )
    })?;
    Ok(line.to_string())
}

pub fn public_keys_in(path: &Path) -> Result<Vec<String>> {
    let shown = path.display();
    let text = fs::read_to_string(path).with_context(|| format!("couldn't read {shown}"))?;
    let keys = text
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .map(|line| public_key(line).map_err(|error| anyhow!("{shown}: {error}")))
        .collect::<Result<Vec<_>>>()?;
    ensure!(!keys.is_empty(), "{shown} has no keys in it");
    Ok(keys)
}

fn check_name(name: &str) -> Result<()> {
    ensure!(!name.is_empty(), "give the user a name");
    ensure!(
        name.len() <= 64
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')),
        "{name:?} can't be a user name. Use letters, digits, '.', '_' and '-', at most 64 of them"
    );
    Ok(())
}

fn parse(text: &str) -> Result<DocumentMut> {
    text.parse()
        .context("the settings file has a mistake in it, so it wasn't changed")
}

fn checked(document: &DocumentMut) -> Result<String> {
    let text = document.to_string();
    let config: Config = toml::from_str(&text).context("the change would break the settings")?;
    config.check()?;
    Ok(text)
}

fn users(document: &mut DocumentMut) -> Result<&mut ArrayOfTables> {
    let item = document
        .entry("user")
        .or_insert(Item::ArrayOfTables(ArrayOfTables::new()));
    item.as_array_of_tables_mut()
        .context("`user` in the settings isn't a list of [[user]] tables")
}

fn position(users: &ArrayOfTables, name: &str) -> Option<usize> {
    users
        .iter()
        .position(|user| user.get("name").and_then(Item::as_str) == Some(name))
}

pub fn check_new_user(text: &str, name: &str) -> Result<()> {
    check_name(name)?;
    let mut document = parse(text)?;
    ensure!(
        position(users(&mut document)?, name).is_none(),
        "{name} is already a user. Remove them first to change how they sign in"
    );
    Ok(())
}

pub fn check_folders(paths: &[PathBuf]) -> Result<()> {
    Roots::new(paths).map(drop)
}

pub fn add_user(text: &str, user: &NewUser) -> Result<String> {
    check_new_user(text, &user.name)?;
    let mut document = parse(text)?;
    let users = users(&mut document)?;
    let mut table = Table::new();
    table.decor_mut().set_prefix("\n");
    table["name"] = value(&user.name);
    if !user.keys.is_empty() {
        table["keys"] = value(user.keys.iter().collect::<toml_edit::Array>());
    }
    if let Some(path) = &user.authorized_keys {
        table["authorized_keys"] = value(path_text(path)?);
    }
    if let Some(hash) = &user.password_hash {
        table["password_hash"] = value(hash);
    }
    if !user.paths.is_empty() {
        let paths = user
            .paths
            .iter()
            .map(|path| path_text(path))
            .collect::<Result<toml_edit::Array>>()?;
        table["paths"] = value(paths);
    }
    users.push(table);
    checked(&document)
}

pub fn remove_user(text: &str, name: &str) -> Result<String> {
    let mut document = parse(text)?;
    let users = users(&mut document)?;
    let Some(index) = position(users, name) else {
        bail!("there's no user called {name}");
    };
    ensure!(
        users.len() > 1,
        "{name} is the only user, and the server needs at least one. Add another user first"
    );
    users.remove(index);
    checked(&document)
}

fn path_text(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_string)
        .with_context(|| format!("{} isn't valid UTF-8", path.display()))
}

pub fn read_settings(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("couldn't read {}", path.display())),
    }
}

const SERVICE_GROUP: &str = "pulse-server";

fn group_id(name: &str) -> Option<u32> {
    let groups = fs::read_to_string("/etc/group").ok()?;
    groups.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == name).then_some(())?;
        fields.nth(1)?.parse().ok()
    })
}

pub fn save_settings(path: &Path, text: &str) -> Result<()> {
    let shown = path.display();
    let old = fs::metadata(path).ok();
    let mode = old
        .as_ref()
        .map_or(0o640, |old| old.permissions().mode() & 0o7777);
    let name = path
        .file_name()
        .context("the settings path has no file name")?;
    // A new file goes to the service's group, or else the folder's, so the service can read it.
    let group = match &old {
        Some(old) => Some(old.gid()),
        None => group_id(SERVICE_GROUP).or_else(|| {
            let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty());
            fs::metadata(parent.unwrap_or(Path::new("."))).ok().map(|folder| folder.gid())
        }),
    };
    let temporary = path.with_file_name(format!(
        ".{}.{}.new",
        name.to_string_lossy(),
        std::process::id()
    ));
    let write = || -> std::io::Result<bool> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temporary)?;
        // Only root can give a file away. Keep the group so the server can still read it.
        let grouped = match (&old, group) {
            (Some(old), _) => fchown(&file, Some(old.uid()), Some(old.gid()))
                .or_else(|_| fchown(&file, None, Some(old.gid())))
                .is_ok(),
            (None, Some(group)) => fchown(&file, None, Some(group)).is_ok(),
            (None, None) => false,
        };
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        Ok(grouped && group != Some(0))
    };
    let grouped = write().map_err(|error| {
        _ = fs::remove_file(&temporary);
        let hint = if error.kind() == ErrorKind::PermissionDenied {
            ". Run it with sudo"
        } else {
            ""
        };
        anyhow!("couldn't save {shown}: {error}{hint}")
    })?;
    if old.is_none() && !grouped {
        warn!(
            "the service may not be able to read {shown}. \
             If it runs as {SERVICE_GROUP}, fix it with: sudo chgrp {SERVICE_GROUP} {shown}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJEGgsiP5AWgKhIonr2voLTsM9V4XmwfmlBAwai1lhp6 a@b";

    const SETTINGS: &str = "\
# My settings
listen = \"0.0.0.0:2222\" # the port

[[user]]
# The first user
name = \"alice\"
keys = [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJEGgsiP5AWgKhIonr2voLTsM9V4XmwfmlBAwai1lhp6 a@b\"]
";

    fn user(name: &str) -> NewUser {
        NewUser {
            name: name.into(),
            keys: vec![KEY.into()],
            ..Default::default()
        }
    }

    #[test]
    fn adding_and_removing_keeps_the_rest_of_the_file() {
        let added = add_user(
            SETTINGS,
            &NewUser {
                paths: vec!["/srv/logs".into()],
                ..user("bob")
            },
        )
        .unwrap();
        assert!(added.starts_with(SETTINGS), "{added}");
        assert!(added.contains("name = \"bob\""));
        assert!(added.contains("paths = [\"/srv/logs\"]"));
        let config: Config = toml::from_str(&added).unwrap();
        assert_eq!(config.users.len(), 2);

        let removed = remove_user(&added, "bob").unwrap();
        assert_eq!(removed.trim_end(), SETTINGS.trim_end());
        assert!(remove_user(&removed, "bob").is_err());
    }

    #[test]
    fn an_empty_file_gets_its_first_user() {
        let added = add_user("", &user("alice")).unwrap();
        let config: Config = toml::from_str(&added).unwrap();
        assert_eq!(config.users[0].name, "alice");
    }

    #[test]
    fn mistakes_change_nothing() {
        assert!(add_user(SETTINGS, &user("alice")).is_err(), "twice");
        assert!(add_user(SETTINGS, &user("bad name")).is_err());
        assert!(add_user(SETTINGS, &user("")).is_err());
        assert!(
            add_user(
                SETTINGS,
                &NewUser {
                    name: "bob".into(),
                    ..Default::default()
                }
            )
            .is_err()
        );
        let hash = NewUser {
            password_hash: Some("hunter2".into()),
            ..user("bob")
        };
        assert!(add_user(SETTINGS, &hash).is_err());
        assert!(add_user("listen = ", &user("bob")).is_err());
        assert!(remove_user(SETTINGS, "alice").is_err(), "the only user");
    }

    #[test]
    fn only_public_keys_are_taken() {
        assert_eq!(public_key(&format!("  {KEY}\n")).unwrap(), KEY);
        assert!(public_key("ssh-ed25519 nonsense").is_err());
        assert!(public_key(&format!("from=\"10.0.0.1\" {KEY}")).is_err());
        let private = "-----BEGIN OPENSSH PRIVATE KEY-----";
        assert!(
            public_key(private)
                .unwrap_err()
                .to_string()
                .contains(".pub")
        );
    }
}
