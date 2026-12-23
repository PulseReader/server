use std::{collections::HashMap, fs::File, net::SocketAddr, sync::Arc};

use log::info;
use russh_sftp::protocol::{
    Attrs, Data, File as Entry, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString,
    Status, StatusCode,
};
use russh_sftp::server::{Handler, StatusReply};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::files::{self, Listing, Roots, file_attributes, read_chunk};

// Each open folder holds two descriptors, and the service allows 16384 (LimitNOFILE).
// Open handles are capped per channel, per user and in all, so one user can't use up the
// descriptors that every other user, and accepting connections, need.
const MOST_OPEN: usize = 128;
const MOST_OPEN_PER_USER: usize = 256;
const MOST_OPEN_IN_ALL: usize = 4096;
const MOST_READ: u32 = 255 * 1024;
const LISTED_AT_ONCE: usize = 100;

enum Open {
    File(Arc<File>),
    Folder(Option<Listing>),
}

/// The open-handle allowance of one user, within the allowance of the whole server.
#[derive(Clone)]
pub(crate) struct Handles {
    user: Arc<Semaphore>,
    all: Arc<Semaphore>,
}

impl Handles {
    pub(crate) fn shared() -> Self {
        let all = Arc::new(Semaphore::new(MOST_OPEN_IN_ALL));
        Self {
            user: all.clone(),
            all,
        }
    }

    pub(crate) fn for_one_user(&self) -> Self {
        Self {
            user: Arc::new(Semaphore::new(MOST_OPEN_PER_USER)),
            all: self.all.clone(),
        }
    }

    fn take(&self) -> Option<[OwnedSemaphorePermit; 2]> {
        Some([
            self.user.clone().try_acquire_owned().ok()?,
            self.all.clone().try_acquire_owned().ok()?,
        ])
    }
}

pub(crate) struct Sftp {
    roots: Arc<Roots>,
    user: String,
    peer: SocketAddr,
    handles: Handles,
    // Each handle keeps its share of the allowance until it's closed.
    open: HashMap<Vec<u8>, (Open, [OwnedSemaphorePermit; 2])>,
    next: u64,
    _slot: OwnedSemaphorePermit,
}

type Answer<T> = Result<T, StatusReply>;

fn read_only() -> StatusReply {
    StatusCode::PermissionDenied.with_message("This server is read-only")
}

fn done(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en-US".into(),
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, StatusCode> + Send + 'static,
) -> Answer<T> {
    files::blocking(work).await.map_err(StatusReply::from)
}

impl Sftp {
    pub(crate) fn new(
        roots: Arc<Roots>,
        user: String,
        handles: Handles,
        peer: SocketAddr,
        slot: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            roots,
            user,
            handles,
            peer,
            open: HashMap::new(),
            next: 0,
            _slot: slot,
        }
    }

    fn keep(&mut self, id: u32, open: Open, share: [OwnedSemaphorePermit; 2]) -> Handle {
        self.next += 1;
        let handle = self.next.to_string();
        self.open.insert(handle.clone().into_bytes(), (open, share));
        Handle {
            id,
            handle: SftpString::from(handle).into(),
        }
    }

    fn room(&self) -> Answer<[OwnedSemaphorePermit; 2]> {
        let share = (self.open.len() < MOST_OPEN)
            .then(|| self.handles.take())
            .flatten();
        share.ok_or_else(|| {
            StatusCode::Failure.with_message("Too many files are open. Close some first")
        })
    }

    fn file(&self, handle: &SftpHandle) -> Answer<Arc<File>> {
        match self.open.get(handle.as_ref()) {
            Some((Open::File(file), _)) => Ok(file.clone()),
            _ => Err(StatusCode::Failure.with_message("That file isn't open")),
        }
    }

    async fn attributes(&self, id: u32, path: SftpString, follow: bool) -> Answer<Attrs> {
        let roots = self.roots.clone();
        let attrs = blocking(move || roots.stat(path.as_bytes(), follow)).await?;
        Ok(Attrs { id, attrs })
    }
}

impl Handler for Sftp {
    type Error = StatusReply;

    fn unimplemented(&self) -> StatusReply {
        StatusCode::OpUnsupported.into()
    }

    async fn open(
        &mut self,
        id: u32,
        path: SftpString,
        flags: OpenFlags,
        _: FileAttributes,
    ) -> Answer<Handle> {
        if flags.bits() != OpenFlags::READ.bits() {
            return Err(read_only());
        }
        let share = self.room()?;
        let (roots, asked) = (self.roots.clone(), path.clone());
        let file = blocking(move || roots.open(asked.as_bytes())).await?;
        info!(
            "{} from {} opened {:?}",
            self.user,
            self.peer,
            path.to_string_lossy()
        );
        Ok(self.keep(id, Open::File(Arc::new(file)), share))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Answer<Status> {
        self.open.remove(handle.as_ref());
        Ok(done(id))
    }

    async fn read(&mut self, id: u32, handle: SftpHandle, offset: u64, len: u32) -> Answer<Data> {
        let file = self.file(&handle)?;
        let data = blocking(move || {
            let data = read_chunk(&file, offset, len.min(MOST_READ) as usize)
                .map_err(|_| StatusCode::Failure)?;
            if data.is_empty() {
                Err(StatusCode::Eof)
            } else {
                Ok(data)
            }
        })
        .await?;
        Ok(Data { id, data })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Answer<Attrs> {
        self.attributes(id, path, true).await
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Answer<Attrs> {
        self.attributes(id, path, false).await
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Answer<Attrs> {
        let attrs = file_attributes(&*self.file(&handle)?)?;
        Ok(Attrs { id, attrs })
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Answer<Handle> {
        let share = self.room()?;
        let roots = self.roots.clone();
        let listing = blocking(move || roots.list(path.as_bytes())).await?;
        Ok(self.keep(id, Open::Folder(Some(listing)), share))
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Answer<Name> {
        let Some((Open::Folder(slot), _)) = self.open.get_mut(handle.as_ref()) else {
            return Err(StatusCode::Failure.with_message("That folder isn't open"));
        };
        let mut listing = slot.take().ok_or(StatusCode::Failure)?;
        let (listing, found) = blocking(move || {
            let found = listing.next(LISTED_AT_ONCE)?;
            Ok((listing, found))
        })
        .await?;
        *slot = Some(listing);
        if found.is_empty() {
            return Err(StatusCode::Eof.into());
        }
        Ok(Name {
            id,
            files: found
                .into_iter()
                .map(|(name, attrs)| Entry::new(name, attrs))
                .collect(),
        })
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Answer<Name> {
        let path = self.roots.absolute(path.as_bytes())?;
        Ok(Name {
            id,
            files: vec![Entry::dummy(path)],
        })
    }

    async fn readlink(&mut self, id: u32, path: SftpString) -> Answer<Name> {
        let roots = self.roots.clone();
        let target = blocking(move || roots.link(path.as_bytes())).await?;
        Ok(Name {
            id,
            files: vec![Entry::dummy(target)],
        })
    }

    async fn write(&mut self, _: u32, _: SftpHandle, _: u64, _: Vec<u8>) -> Answer<Status> {
        Err(read_only())
    }

    async fn setstat(&mut self, _: u32, _: SftpString, _: FileAttributes) -> Answer<Status> {
        Err(read_only())
    }

    async fn fsetstat(&mut self, _: u32, _: SftpHandle, _: FileAttributes) -> Answer<Status> {
        Err(read_only())
    }

    async fn remove(&mut self, _: u32, _: SftpString) -> Answer<Status> {
        Err(read_only())
    }

    async fn mkdir(&mut self, _: u32, _: SftpString, _: FileAttributes) -> Answer<Status> {
        Err(read_only())
    }

    async fn rmdir(&mut self, _: u32, _: SftpString) -> Answer<Status> {
        Err(read_only())
    }

    async fn rename(&mut self, _: u32, _: SftpString, _: SftpString) -> Answer<Status> {
        Err(read_only())
    }

    async fn symlink(&mut self, _: u32, _: SftpString, _: SftpString) -> Answer<Status> {
        Err(read_only())
    }
}
