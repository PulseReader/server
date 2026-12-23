use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    os::unix::{ffi::OsStrExt, fs::FileExt},
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use russh_sftp::protocol::{FileAttributes, StatusCode};
use rustix::{
    fd::OwnedFd,
    fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat, open, openat, readlinkat, statat},
    io::Errno,
};

type Answer<T> = std::result::Result<T, StatusCode>;

#[derive(Debug)]
pub(crate) struct Roots(Vec<Root>);

#[derive(Debug)]
struct Root {
    shown: PathBuf,
    real: PathBuf,
}

struct Place {
    parent: OwnedFd,
    name: OsString,
}

fn status(error: Errno) -> StatusCode {
    match error {
        Errno::NOENT | Errno::NOTDIR => StatusCode::NoSuchFile,
        Errno::ACCESS | Errno::PERM | Errno::LOOP => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

fn io_status(error: io::Error) -> StatusCode {
    Errno::from_io_error(&error).map_or(StatusCode::Failure, status)
}

pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Answer<T> + Send + 'static,
) -> Answer<T> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or(Err(StatusCode::Failure))
}

pub(crate) fn read_chunk(file: &File, offset: u64, most: usize) -> io::Result<Vec<u8>> {
    let mut data = vec![0; most];
    let read = file.read_at(&mut data, offset)?;
    data.truncate(read);
    Ok(data)
}

fn folder_flags() -> OFlags {
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    #[cfg(target_os = "linux")]
    let flags = flags | OFlags::PATH;
    flags
}

fn tidy(path: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for part in path.components() {
        match part {
            Component::Normal(name) => out.push(name),
            Component::ParentDir => _ = out.pop(),
            _ => {}
        }
    }
    out
}

impl Roots {
    pub(crate) fn new(paths: &[PathBuf]) -> Result<Self> {
        ensure!(!paths.is_empty(), "list at least one folder in paths");
        let roots = paths.iter().map(|path| {
            let shown = path.display();
            ensure!(path.is_absolute(), "{shown} must start with /");
            let real = path
                .canonicalize()
                .with_context(|| format!("couldn't open {shown}"))?;
            ensure!(real.is_dir(), "{shown} isn't a folder");
            ensure!(
                real != Path::new("/"),
                "{shown} would share the whole computer. Choose a folder inside it"
            );
            Ok(Root {
                shown: tidy(path),
                real,
            })
        });
        Ok(Self(roots.collect::<Result<_>>()?))
    }

    pub(crate) fn shown(&self) -> impl Iterator<Item = &Path> {
        self.0.iter().map(|root| root.shown.as_path())
    }

    pub(crate) fn absolute(&self, asked: &[u8]) -> Answer<PathBuf> {
        self.resolve(asked).map(|(shown, _)| shown)
    }

    fn resolve(&self, asked: &[u8]) -> Answer<(PathBuf, PathBuf)> {
        if asked.contains(&0) {
            return Err(StatusCode::NoSuchFile);
        }
        let shown = tidy(&self.0[0].shown.join(OsStr::from_bytes(asked)));
        let real = self.inside(&shown)?;
        Ok((shown, real))
    }

    fn inside(&self, path: &Path) -> Answer<PathBuf> {
        self.0
            .iter()
            .find_map(|root| {
                path.strip_prefix(&root.shown)
                    .or_else(|_| path.strip_prefix(&root.real))
                    .ok()
                    .map(|rest| root.real.join(rest))
            })
            .ok_or(StatusCode::PermissionDenied)
    }

    fn find(&self, asked: &[u8], follow: bool) -> Answer<Place> {
        let (_, path) = self.resolve(asked)?;
        let is_root = self.0.iter().any(|root| root.real == path);
        let real = match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) if !follow && !is_root => {
                parent.canonicalize().map_err(io_status)?.join(name)
            }
            _ => path.canonicalize().map_err(io_status)?,
        };
        let (root, rest) = self
            .0
            .iter()
            .find_map(|root| Some((root, real.strip_prefix(&root.real).ok()?)))
            .ok_or(StatusCode::PermissionDenied)?;
        let mut parent = open(&root.real, folder_flags(), Mode::empty()).map_err(status)?;
        let Some(name) = rest.file_name() else {
            return Ok(Place {
                parent,
                name: ".".into(),
            });
        };
        for part in rest.parent().unwrap_or(Path::new("")).components() {
            parent =
                openat(&parent, part.as_os_str(), folder_flags(), Mode::empty()).map_err(status)?;
        }
        Ok(Place {
            parent,
            name: name.to_owned(),
        })
    }

    pub(crate) fn stat(&self, asked: &[u8], follow: bool) -> Answer<FileAttributes> {
        Ok(attributes(&self.find(asked, follow)?.stat()?))
    }

    pub(crate) fn identity(&self, asked: &[u8]) -> Answer<(u64, u64)> {
        Ok(identity(&self.find(asked, true)?.stat()?))
    }

    pub(crate) fn link(&self, asked: &[u8]) -> Answer<Vec<u8>> {
        let place = self.find(asked, false)?;
        readlinkat(&place.parent, &place.name, Vec::new())
            .map(|target| target.into_bytes())
            .map_err(status)
    }

    pub(crate) fn open(&self, asked: &[u8]) -> Answer<File> {
        let place = self.find(asked, true)?;
        let flags =
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        if !is_file(&place.stat()?) {
            return Err(StatusCode::PermissionDenied);
        }
        let file = openat(&place.parent, &place.name, flags, Mode::empty()).map_err(status)?;
        if !is_file(&rustix::fs::fstat(&file).map_err(status)?) {
            return Err(StatusCode::PermissionDenied);
        }
        Ok(File::from(file))
    }

    pub(crate) fn list(&self, asked: &[u8]) -> Answer<Listing> {
        let place = self.find(asked, true)?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let folder = openat(&place.parent, &place.name, flags, Mode::empty()).map_err(status)?;
        let entries = Dir::read_from(&folder).map_err(status)?;
        Ok(Listing { folder, entries })
    }
}

impl Place {
    fn stat(&self) -> Answer<Stat> {
        statat(&self.parent, &self.name, AtFlags::SYMLINK_NOFOLLOW).map_err(status)
    }
}

pub(crate) struct Listing {
    folder: OwnedFd,
    entries: Dir,
}

impl Listing {
    pub(crate) fn next(&mut self, most: usize) -> Answer<Vec<(Vec<u8>, FileAttributes)>> {
        let mut found = Vec::new();
        while found.len() < most {
            let Some(entry) = self.entries.read() else {
                break;
            };
            let name = entry.map_err(status)?.file_name().to_bytes().to_vec();
            if name == b"." || name == b".." {
                continue;
            }
            let path = OsStr::from_bytes(&name);
            if let Ok(stat) = statat(&self.folder, path, AtFlags::SYMLINK_NOFOLLOW) {
                found.push((name, attributes(&stat)));
            }
        }
        Ok(found)
    }
}

#[allow(clippy::unnecessary_cast)]
pub(crate) fn identity(stat: &Stat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}

fn is_file(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
}

pub(crate) fn file_attributes(file: &File) -> Answer<FileAttributes> {
    rustix::fs::fstat(file)
        .map(|stat| attributes(&stat))
        .map_err(status)
}

#[allow(clippy::unnecessary_cast)]
fn attributes(stat: &Stat) -> FileAttributes {
    FileAttributes {
        size: Some(stat.st_size as u64),
        uid: Some(stat.st_uid),
        gid: Some(stat.st_gid),
        permissions: Some(stat.st_mode as u32),
        atime: Some(stat.st_atime as u32),
        mtime: Some(stat.st_mtime as u32),
        ..Default::default()
    }
}
