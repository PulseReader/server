use std::{fs::File, net::SocketAddr, os::unix::fs::FileExt, sync::Arc, time::Duration};

use clap::Parser;
use log::{debug, info};
use russh::{Channel, ChannelMsg, server::Msg};
use russh_sftp::protocol::StatusCode;
use rustix::fs::fstat;
use tokio::time::sleep;

use crate::files::{Roots, blocking, identity, read_chunk};

const CHECK_EVERY: Duration = Duration::from_millis(250);
const MOST_SENT: u64 = 64 * 1024;
const MOST_LINES: u64 = 10_000;
const LOOK_BACK: u64 = 8 * 1024 * 1024;
const STDERR: u32 = 1;

/// Streams a log file as it grows. Keeps going when the log is rotated or truncated.
#[derive(Debug, Parser)]
#[command(name = "follow")]
pub(crate) struct Follow {
    /// Start with this many of the last lines
    #[arg(
        short = 'n',
        long,
        default_value_t = 10,
        value_parser = clap::value_parser!(u64).range(0..=MOST_LINES),
        conflicts_with = "offset"
    )]
    lines: u64,

    /// Start at this byte instead, for example to carry on after reconnecting
    #[arg(long, value_name = "BYTES")]
    offset: Option<u64>,

    /// The file to follow
    path: String,
}

pub(crate) fn parse(command: &[u8]) -> Option<Result<Follow, (String, u32)>> {
    let rest = command.strip_prefix(b"follow")?;
    if !rest.is_empty() && !rest[0].is_ascii_whitespace() {
        return None;
    }
    let words = std::str::from_utf8(command).ok().and_then(shlex::split);
    let Some(words) = words else {
        return Some(Err((
            "follow: couldn't read the command. Check its quotes\n".into(),
            2,
        )));
    };
    Some(Follow::try_parse_from(words).map_err(|error| {
        (
            error.render().to_string(),
            u32::try_from(error.exit_code()).unwrap_or(2),
        )
    }))
}

pub(crate) async fn reply(channel: Channel<Msg>, text: String, code: u32) {
    if code == 0 {
        _ = channel.data_bytes(text.into_bytes()).await;
    } else {
        _ = channel.extended_data_bytes(STDERR, text.into_bytes()).await;
    }
    finish(&channel, code).await;
}

async fn finish(channel: &Channel<Msg>, code: u32) {
    _ = channel.exit_status(code).await;
    _ = channel.eof().await;
    _ = channel.close().await;
}

fn reason(code: StatusCode) -> &'static str {
    match code {
        StatusCode::NoSuchFile => "no such file",
        StatusCode::PermissionDenied => {
            "not allowed. Only files in the shared folders can be followed"
        }
        _ => "couldn't read it",
    }
}

pub(crate) async fn run(
    channel: Channel<Msg>,
    roots: Arc<Roots>,
    follow: Follow,
    user: String,
    peer: SocketAddr,
) {
    let path = follow.path.clone();
    let mut follower = match blocking(move || Follower::open(roots, follow)).await {
        Ok(follower) => follower,
        Err(code) => {
            let text = format!("follow: {path}: {}\n", reason(code));
            return reply(channel, text, 1).await;
        }
    };
    info!("{user} from {peer} is following {path:?}");
    let (mut incoming, out) = channel.split();
    loop {
        let Ok((back, step)) = tokio::task::spawn_blocking(move || {
            let step = follower.step();
            (follower, step)
        })
        .await
        else {
            break;
        };
        follower = back;
        let (sent, busy) = match step {
            Step::Data(data) => (out.data_bytes(data).await, true),
            Step::Note(note) => {
                let text = format!("follow: {path} {note}\n");
                (
                    out.extended_data_bytes(STDERR, text.into_bytes()).await,
                    true,
                )
            }
            Step::Idle => (Ok(()), false),
        };
        if sent.is_err() {
            break;
        }
        // Checked first, so a closed channel is noticed at once and client input can't pile up.
        let pause = if busy { Duration::ZERO } else { CHECK_EVERY };
        tokio::select! {
            biased;
            message = incoming.wait() => {
                if matches!(message, None | Some(ChannelMsg::Close)) {
                    break;
                }
            }
            _ = sleep(pause) => {}
        }
    }
    debug!("{user} from {peer} stopped following {path:?}");
}

enum Step {
    Data(Vec<u8>),
    Note(&'static str),
    Idle,
}

struct Follower {
    roots: Arc<Roots>,
    path: String,
    file: File,
    id: (u64, u64),
    position: u64,
}

impl Follower {
    fn open(roots: Arc<Roots>, follow: Follow) -> Result<Self, StatusCode> {
        let file = roots.open(follow.path.as_bytes())?;
        let stat = fstat(&file).map_err(|_| StatusCode::Failure)?;
        let size = stat.st_size as u64;
        let position = match follow.offset {
            Some(offset) if offset <= size => offset,
            // Shorter than where the client stopped: the log was replaced since.
            Some(_) => 0,
            None => last_lines(&file, size, follow.lines).map_err(|_| StatusCode::Failure)?,
        };
        Ok(Self {
            roots,
            path: follow.path,
            file,
            id: identity(&stat),
            position,
        })
    }

    fn step(&mut self) -> Step {
        let Ok(stat) = fstat(&self.file) else {
            return Step::Idle;
        };
        let size = stat.st_size as u64;
        if size < self.position {
            self.position = 0;
            return Step::Note("was truncated, so it's read again from the start");
        }
        if size > self.position {
            let most = (size - self.position).min(MOST_SENT) as usize;
            return match read_chunk(&self.file, self.position, most) {
                Ok(data) if !data.is_empty() => {
                    self.position += data.len() as u64;
                    Step::Data(data)
                }
                _ => Step::Idle,
            };
        }
        // Caught up: if the path now leads to another file, the log was rotated.
        match self.roots.identity(self.path.as_bytes()) {
            Ok(id) if id != self.id => match self.roots.open(self.path.as_bytes()) {
                Ok(file) => {
                    self.id = fstat(&file).map(|stat| identity(&stat)).unwrap_or(id);
                    self.file = file;
                    self.position = 0;
                    Step::Note("was replaced, so the new file is followed")
                }
                Err(_) => Step::Idle,
            },
            _ => Step::Idle,
        }
    }
}

fn last_lines(file: &File, size: u64, lines: u64) -> std::io::Result<u64> {
    if lines == 0 {
        return Ok(size);
    }
    let stop = size.saturating_sub(LOOK_BACK);
    let mut buffer = [0; 8192];
    let mut end = size;
    let mut seen = 0;
    while end > stop {
        let start = end.saturating_sub(buffer.len() as u64).max(stop);
        let chunk = &mut buffer[..(end - start) as usize];
        file.read_exact_at(chunk, start)?;
        for (at, byte) in chunk.iter().enumerate().rev() {
            let place = start + at as u64;
            if *byte == b'\n' && place + 1 != size {
                seen += 1;
                if seen == lines {
                    return Ok(place + 1);
                }
            }
        }
        end = start;
    }
    Ok(stop)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start(text: &str, lines: u64) -> u64 {
        let path = std::env::temp_dir().join(format!("pulse-follow-{}", std::process::id()));
        std::fs::write(&path, text).unwrap();
        let file = File::open(&path).unwrap();
        let start = last_lines(&file, text.len() as u64, lines).unwrap();
        _ = std::fs::remove_file(&path);
        start
    }

    #[test]
    fn the_last_lines_are_found() {
        let text = "one\ntwo\nthree\n";
        assert_eq!(start(text, 0), 14);
        assert_eq!(start(text, 1), 8);
        assert_eq!(start(text, 2), 4);
        assert_eq!(start(text, 3), 0);
        assert_eq!(start(text, 10), 0);
        assert_eq!(start("one\ntwo", 1), 4);
        assert_eq!(start("", 5), 0);
    }

    #[test]
    fn only_follow_commands_are_taken() {
        assert!(parse(b"id").is_none());
        assert!(parse(b"followme /x").is_none());
        let follow = parse(b"follow -n 0 '/var/log/my app.log'")
            .unwrap()
            .unwrap();
        assert_eq!(
            (follow.lines, follow.path.as_str()),
            (0, "/var/log/my app.log")
        );
        assert_eq!(parse(b"follow --help").unwrap().unwrap_err().1, 0);
        for wrong in [
            &b"follow"[..],
            b"follow -n 0 --offset 5 /x",
            b"follow '/x",
            b"follow -n 99999 /x",
        ] {
            assert_eq!(parse(wrong).unwrap().unwrap_err().1, 2, "{wrong:?}");
        }
    }
}
