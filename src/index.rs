use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    net::SocketAddr,
    os::unix::fs::{FileExt, MetadataExt},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use log::{debug, info, warn};
use pulse_core::{
    Asked, Assembler, BlockLines, CUSTOM_PATTERN, Clock, Cutter, Fields, FileInfo, Format, Formats,
    INDEX_VERSION, IndexRequest, LevelSet, Line, LineId, MOST_FRAME, Matcher, Millis, Parent,
    PatternFormat, Piece, Severity, SourceId, Splitter, ToApp, ToServer, describe, judge_lines,
    marked, read_block,
};
use russh::{ChannelStream, server::Msg};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    time::timeout,
};

use crate::{Config, files::Roots, release};

const PIECE_LINES: usize = 512;
const CHUNK: usize = 1024 * 1024;
const LARGEST_PIECE: u64 = 64 * 1024 * 1024;
const WORKERS: usize = 2;
const QUEUED: usize = 64;
const MOST_QUERIES: usize = 4;
const MOST_ASKED: usize = 64 * 1024;
const FIRST_WITHIN: Duration = Duration::from_secs(30);
const LOOK: Duration = Duration::from_millis(200);
pub(crate) const SWEEP_EVERY: Duration = Duration::from_secs(30);

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct Permits {
    taken: Mutex<usize>,
    freed: Condvar,
}

struct Permit<'a>(&'a Permits);

impl Permits {
    fn take(&self) -> Permit<'_> {
        let mut taken = locked(&self.taken);
        while *taken >= WORKERS {
            taken = self
                .freed
                .wait(taken)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *taken += 1;
        Permit(self)
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        *locked(&self.0.taken) -= 1;
        self.0.freed.notify_one();
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    identity: (u64, u64),
    shape: Vec<u8>,
}

struct State {
    pieces: Vec<Arc<Piece>>,
    end: u64,
    parent: Parent,
    building: bool,
    broken: bool,
    users: usize,
    idle_since: Instant,
    size: usize,
}

#[derive(Default)]
struct Looked {
    fields: Option<Fields>,
    severities: Vec<Severity>,
}

struct Built {
    assembler: Assembler,
    info: FileInfo,
    state: Mutex<State>,
    changed: Condvar,
    looked: Mutex<Looked>,
}

pub(crate) struct Indexes {
    held: Mutex<HashMap<Key, Arc<Built>>>,
    permits: Permits,
    below_load: u8,
    memory: usize,
    keep: Duration,
}

struct Refusal {
    busy: bool,
    reason: &'static str,
}

struct Opened {
    built: Arc<Built>,
    file: Arc<File>,
}

impl Drop for Opened {
    fn drop(&mut self) {
        let mut state = locked(&self.built.state);
        state.users -= 1;
        state.idle_since = Instant::now();
    }
}

fn read_text(path: &str) -> Option<String> {
    fs::read_to_string(path).ok()
}

fn share(used: f64, of: f64) -> f64 {
    if of > 0.0 { used / of * 100.0 } else { 0.0 }
}

fn load() -> f64 {
    let cores = thread::available_parallelism().map_or(1, |cores| cores.get());
    let processor = read_text("/proc/loadavg")
        .and_then(|text| text.split_whitespace().next()?.parse::<f64>().ok())
        .map_or(0.0, |waiting| share(waiting, cores as f64));
    let memory = read_text("/proc/meminfo").map_or(0.0, |text| {
        let held = |name: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(name))
                .and_then(|rest| rest.split_whitespace().next()?.parse::<f64>().ok())
        };
        match (held("MemTotal:"), held("MemAvailable:")) {
            (Some(total), Some(free)) => share(total - free, total),
            _ => 0.0,
        }
    });
    let number = |path| read_text(path).and_then(|text| text.trim().parse::<f64>().ok());
    let container = match (
        number("/sys/fs/cgroup/memory.current"),
        number("/sys/fs/cgroup/memory.max"),
    ) {
        (Some(used), Some(most)) => share(used, most),
        _ => 0.0,
    };
    processor.max(memory).max(container)
}

fn assembler(request: &IndexRequest) -> Option<Assembler> {
    let zone = Clock {
        offset: request.zone,
    };
    let formats = pulse_parsers::built_in(zone);
    let custom = PatternFormat::new(&request.pattern)
        .ok()
        .map(|format| Arc::new(format) as Arc<dyn Format>);
    let preferred = if request.format.eq_ignore_ascii_case(CUSTOM_PATTERN) {
        custom.clone()
    } else {
        formats
            .iter()
            .find(|format| format.name().eq_ignore_ascii_case(&request.format))
            .cloned()
    }?;
    let others = custom.into_iter().chain(formats).collect();
    Some(Assembler::new(
        SourceId(0),
        Formats::new(Some(preferred), others),
        request.roles.clone(),
    ))
}

fn after_last_newline(file: &File, from: u64, to: u64) -> Option<u64> {
    let mut buffer = vec![0; 64 * 1024];
    let mut end = to;
    while end > from {
        let start = end.saturating_sub(buffer.len() as u64).max(from);
        let chunk = &mut buffer[..(end - start) as usize];
        file.read_exact_at(chunk, start).ok()?;
        if let Some(at) = chunk.iter().rposition(|byte| *byte == b'\n') {
            return Some(start + at as u64 + 1);
        }
        end = start;
    }
    None
}

fn parsed(built: &Built, file: &File, piece: &Piece) -> Option<Vec<Arc<Line>>> {
    let block = &piece.block;
    let length = block
        .to
        .checked_sub(block.from)
        .filter(|l| *l <= LARGEST_PIECE)?;
    let mut bytes = vec![0; length as usize];
    file.read_exact_at(&mut bytes, block.from).ok()?;
    read_block(&built.assembler, &built.info, 0, block, &bytes)
}

fn weight(piece: &Piece) -> usize {
    let names: usize = piece
        .names
        .iter()
        .map(|name| size_of::<String>() + name.len())
        .sum();
    size_of::<Piece>() + size_of_val(piece.listed.as_slice()) + piece.held.len() * 32 + 64 + names
}

impl Built {
    fn add(&self, piece: Piece) -> bool {
        if piece.block.to - piece.block.from > LARGEST_PIECE {
            return false;
        }
        let mut state = locked(&self.state);
        state.size += weight(&piece);
        state.pieces.push(Arc::new(piece));
        self.changed.notify_all();
        true
    }

    fn extend(&self, file: &File, to: u64) -> Option<()> {
        let (from, parent) = {
            let state = locked(&self.state);
            (state.end, state.parent.clone())
        };
        let Some(end) = after_last_newline(file, from, to) else {
            return Some(());
        };
        let mut assembler = self.assembler.fork();
        assembler.resume(parent.clone());
        let mut cutter = Cutter::new(parent, PIECE_LINES);
        let mut splitter = Splitter::at(from);
        let mut buffer = vec![0; CHUNK];
        let mut lines = Vec::new();
        let mut at = from;
        while at < end {
            let wanted = (end - at).min(CHUNK as u64) as usize;
            file.read_exact_at(&mut buffer[..wanted], at).ok()?;
            at += wanted as u64;
            splitter.push(&buffer[..wanted], |offset, text| {
                assembler.push(&self.info, 0, offset, &text, &mut lines);
            });
            cutter.push(lines.drain(..));
            while let Some((block, lines)) = cutter.cut() {
                if !self.add(describe(block, &lines, cutter.parent())) {
                    return None;
                }
            }
        }
        assembler.end(&self.info, &mut lines);
        cutter.push(lines.drain(..));
        while let Some((block, lines)) = cutter.cut() {
            if !self.add(describe(block, &lines, cutter.parent())) {
                return None;
            }
        }
        if let Some((block, lines)) = cutter.last(end)
            && !self.add(describe(block, &lines, cutter.parent()))
        {
            return None;
        }
        let mut state = locked(&self.state);
        state.end = end;
        state.parent = cutter.parent();
        Some(())
    }

    fn still_matches(&self, file: &File, size: u64) -> bool {
        let (building, broken, end, last) = {
            let state = locked(&self.state);
            (
                state.building,
                state.broken,
                state.end,
                state.pieces.last().cloned(),
            )
        };
        if broken || size < end {
            return false;
        }
        building || last.is_none_or(|piece| parsed(self, file, &piece).is_some())
    }
}

impl Indexes {
    pub(crate) fn new(config: &Config) -> Self {
        Self {
            held: Mutex::default(),
            permits: Permits::default(),
            below_load: config.index_below_load,
            memory: config.index_memory_mb.saturating_mul(1024 * 1024),
            keep: Duration::from_secs(config.index_keep_minutes.saturating_mul(60)),
        }
    }

    fn busy(&self, held: &HashMap<Key, Arc<Built>>) -> bool {
        let size: usize = held.values().map(|built| locked(&built.state).size).sum();
        self.below_load == 0 || size >= self.memory || load() >= f64::from(self.below_load)
    }

    pub(crate) fn sweep(&self) {
        let mut held = locked(&self.held);
        let before = held.len();
        held.retain(|_, built| {
            let state = locked(&built.state);
            state.users > 0 || state.building || state.idle_since.elapsed() < self.keep
        });
        let mut idle: Vec<_> = held
            .iter()
            .filter_map(|(key, built)| {
                let state = locked(&built.state);
                (state.users == 0 && !state.building).then(|| (state.idle_since, key.clone()))
            })
            .collect();
        idle.sort_by_key(|(since, _)| *since);
        let mut size: usize = held.values().map(|built| locked(&built.state).size).sum();
        for (_, key) in idle {
            if size < self.memory {
                break;
            }
            if let Some(built) = held.remove(&key) {
                size -= locked(&built.state).size;
            }
        }
        if held.len() < before {
            release::freed_memory();
        }
    }

    fn open(
        self: &Arc<Self>,
        roots: &Roots,
        path: &str,
        request: &IndexRequest,
    ) -> Result<Opened, Refusal> {
        let refused = |busy, reason| Refusal { busy, reason };
        let file = roots
            .open(path.as_bytes())
            .map_err(|_| refused(false, "that file can't be opened"))?;
        let found = file
            .metadata()
            .map_err(|_| refused(false, "that file can't be read"))?;
        let parsing = assembler(request).ok_or_else(|| refused(false, "unknown format"))?;
        let shape = ToServer::Open {
            version: INDEX_VERSION,
            path: String::new(),
            request: request.clone(),
        }
        .frame();
        let key = Key {
            identity: (found.dev(), found.ino()),
            shape,
        };
        let file = Arc::new(file);
        let mut held = locked(&self.held);
        let known = held
            .get(&key)
            .filter(|built| built.still_matches(&file, found.len()))
            .cloned();
        let built = match known {
            Some(built) => built,
            None => {
                held.remove(&key);
                if self.busy(&held) {
                    return Err(refused(true, "the server is busy"));
                }
                let modified = (found.mtime() > 0).then(|| found.mtime() as Millis * 1_000);
                let built = Arc::new(Built {
                    assembler: parsing,
                    info: FileInfo {
                        name: path.rsplit('/').next().unwrap_or(path).to_string(),
                        path: path.to_string(),
                        size: found.len(),
                        modified,
                        identity: Some(found.ino()),
                        can_read: true,
                    },
                    state: Mutex::new(State {
                        pieces: Vec::new(),
                        end: 0,
                        parent: None,
                        building: false,
                        broken: false,
                        users: 0,
                        idle_since: Instant::now(),
                        size: 0,
                    }),
                    changed: Condvar::new(),
                    looked: Mutex::default(),
                });
                held.insert(key, built.clone());
                built
            }
        };
        let grew = {
            let state = locked(&built.state);
            !state.building && found.len() > state.end
        };
        let start = grew && (locked(&built.state).pieces.is_empty() || !self.busy(&held));
        {
            let mut state = locked(&built.state);
            state.users += 1;
            state.building |= start;
        }
        drop(held);
        if start {
            let (indexes, building, reading) = (self.clone(), built.clone(), file.clone());
            let size = found.len();
            thread::spawn(move || {
                let _ = rustix::process::nice(10);
                let _permit = indexes.permits.take();
                let started = Instant::now();
                let done = building.extend(&reading, size);
                let mut state = locked(&building.state);
                state.building = false;
                state.broken = done.is_none();
                building.changed.notify_all();
                match done {
                    Some(()) => info!(
                        "indexed {} in {:.1?}: {} blocks, {} KB",
                        building.info.path,
                        started.elapsed(),
                        state.pieces.len(),
                        state.size / 1024
                    ),
                    None => warn!("couldn't index {}", building.info.path),
                }
                release::freed_memory();
            });
        }
        Ok(Opened { built, file })
    }
}

fn send(out: &mpsc::Sender<Vec<u8>>, message: ToApp) -> bool {
    out.blocking_send(message.frame()).is_ok()
}

fn stream_pieces(built: &Built, out: &mpsc::Sender<Vec<u8>>, closed: &AtomicBool) {
    let mut sent = 0;
    loop {
        let (pieces, finished) = {
            let mut state = locked(&built.state);
            while state.pieces.len() <= sent && state.building && !closed.load(Ordering::Relaxed) {
                state = built
                    .changed
                    .wait_timeout(state, LOOK)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            let pieces = state.pieces[sent..].to_vec();
            let finished = (!state.building).then_some((state.end, state.broken));
            (pieces, finished)
        };
        sent += pieces.len();
        for piece in pieces {
            if closed.load(Ordering::Relaxed) || !send(out, ToApp::Piece((*piece).clone())) {
                return;
            }
        }
        if closed.load(Ordering::Relaxed) {
            return;
        }
        match finished {
            Some((end, false)) => {
                send(out, ToApp::Built { end });
                return;
            }
            Some((_, true)) => return,
            None => {}
        }
    }
}

struct Question {
    id: u32,
    from: usize,
    asked: Asked,
    cancelled: Arc<AtomicBool>,
}

fn together<T: Send>(
    items: &[(usize, Arc<Piece>)],
    with: impl Fn(usize, &Piece) -> Option<T> + Sync,
) -> Option<Vec<(usize, T)>> {
    thread::scope(|scope| {
        let working: Vec<_> = items
            .iter()
            .map(|(number, piece)| {
                let with = &with;
                scope.spawn(move || Some((*number, with(*number, piece)?)))
            })
            .collect();
        working
            .into_iter()
            .map(|worker| worker.join().ok().flatten())
            .collect()
    })
}

fn threads() -> usize {
    let cores = thread::available_parallelism().map_or(1, |cores| cores.get());
    (cores / 2).clamp(1, 4)
}

fn answer(opened: &Opened, question: &Question, out: &mpsc::Sender<Vec<u8>>) -> Option<()> {
    let built = &*opened.built;
    let Question {
        id,
        from,
        asked,
        cancelled,
    } = question;
    let pieces: Vec<(usize, Arc<Piece>)> = {
        let state = locked(&built.state);
        state
            .pieces
            .iter()
            .cloned()
            .enumerate()
            .skip(*from)
            .collect()
    };
    let fields: HashSet<&str> = asked.fields.iter().map(String::as_str).collect();
    let matcher = || Matcher::new(&asked.filter, |name| fields.contains(name));
    let terms: Vec<_> = matcher().field_terms().cloned().collect();
    let levels: &LevelSet = &asked.levels;
    let plain = !matcher().reads_message();
    let within = |piece: &Piece| {
        asked.filter.range.contains(piece.first.0) && asked.filter.range.contains(piece.last.0)
    };
    let stop = || cancelled.load(Ordering::Relaxed);

    let looked_up = if terms.is_empty() || !plain {
        None
    } else {
        let names: Vec<&str> = terms.iter().map(|term| term.field.as_str()).collect();
        let mut looked = locked(&built.looked);
        let Looked {
            fields: held,
            severities,
        } = &mut *looked;
        if held.is_none() {
            *held = Fields::new().ok();
        }
        let table = held.as_mut()?;
        let wanted: Vec<u32> = pieces.iter().map(|(number, _)| *number as u32).collect();
        let missing: Vec<_> = table
            .missing(&wanted, &names)
            .into_iter()
            .filter_map(|number| {
                pieces
                    .iter()
                    .find(|(held, _)| *held == number as usize)
                    .cloned()
            })
            .collect();
        for group in missing.chunks(threads()) {
            if stop() {
                return None;
            }
            let read: Vec<(u32, BlockLines)> = together(group, |_, piece| {
                parsed(built, &opened.file, piece).map(Arc::new)
            })?
            .into_iter()
            .map(|(number, lines)| (number as u32, lines))
            .collect();
            for (_, lines) in &read {
                for severity in lines.iter().filter_map(|line| line.severity.as_ref()) {
                    if !severities.contains(severity) {
                        severities.push(severity.clone());
                    }
                }
            }
            let code = |line: &Line| {
                let found = line
                    .severity
                    .as_ref()
                    .and_then(|severity| severities.iter().position(|held| held == severity));
                found.map_or(0, |at| u16::try_from(at + 1).unwrap_or(0))
            };
            table.add(&read, &names, code).ok()?;
        }
        Some((table.matching(&terms).ok()?, severities.clone()))
    };

    for group in pieces.chunks(threads()) {
        if stop() {
            return None;
        }
        let judged = together(group, |number, piece| {
            if let Some((matching, severities)) = &looked_up
                && within(piece)
            {
                let found = matching.get(&(number as u32));
                let matcher = matcher();
                let id = LineId {
                    at: piece.first.0,
                    source: SourceId(0),
                    file: 0,
                    offset: piece.first.1,
                };
                let mark = |line| {
                    let code = found.and_then(|found| found.severity(line));
                    code.map_or(0, |code| {
                        let severity = usize::from(code)
                            .checked_sub(1)
                            .and_then(|at| severities.get(at));
                        matcher
                            .judge_indexed(id, severity, levels)
                            .map_or(0, marked)
                    })
                };
                return Some((0..piece.block.count).map(mark).collect::<Vec<u16>>());
            }
            let lines = parsed(built, &opened.file, piece)?;
            Some(judge_lines(&matcher(), levels, &lines))
        })?;
        for (number, marks) in judged {
            let message = ToApp::Marks {
                id: *id,
                piece: number as u32,
                marks,
            };
            if !send(out, message) {
                return None;
            }
        }
    }
    send(out, ToApp::Answered { id: *id }).then_some(())
}

async fn frame(from: &mut (impl AsyncReadExt + Unpin)) -> Option<ToServer> {
    let length = from.read_u32_le().await.ok()? as usize;
    if length > MOST_ASKED.min(MOST_FRAME) {
        return None;
    }
    let mut payload = vec![0; length];
    from.read_exact(&mut payload).await.ok()?;
    ToServer::read(&payload)
}

pub(crate) async fn serve(
    stream: ChannelStream<Msg>,
    indexes: Arc<Indexes>,
    roots: Arc<Roots>,
    user: String,
    peer: SocketAddr,
) {
    let (mut incoming, mut outgoing) = tokio::io::split(stream);
    let Ok(Some(ToServer::Open {
        version,
        path,
        request,
    })) = timeout(FIRST_WITHIN, frame(&mut incoming)).await
    else {
        return;
    };
    let (out, mut queued) = mpsc::channel::<Vec<u8>>(QUEUED);
    let writing = tokio::spawn(async move {
        while let Some(frame) = queued.recv().await {
            if outgoing.write_all(&frame).await.is_err() || outgoing.flush().await.is_err() {
                break;
            }
        }
        _ = outgoing.shutdown().await;
    });
    let opening = {
        let (indexes, roots, path) = (indexes.clone(), roots.clone(), path.clone());
        tokio::task::spawn_blocking(move || {
            if version != INDEX_VERSION {
                return Err(Refusal {
                    busy: false,
                    reason: "a different version",
                });
            }
            indexes.open(&roots, &path, &request)
        })
    };
    let opened = match opening.await {
        Ok(Ok(opened)) => Arc::new(opened),
        Ok(Err(refused)) => {
            debug!("refused to index {path:?} for {user} from {peer}");
            let answer = ToApp::Refused {
                busy: refused.busy,
                reason: refused.reason.into(),
            };
            _ = out.send(answer.frame()).await;
            drop(out);
            _ = writing.await;
            return;
        }
        Err(_) => return,
    };
    info!("{user} from {peer} opened the index of {path:?}");
    let greeting = ToApp::Opened {
        modified: opened.built.info.modified,
    };
    if out.send(greeting.frame()).await.is_err() {
        return;
    }
    let closed = Arc::new(AtomicBool::new(false));
    {
        let (opened, out, closed) = (opened.clone(), out.clone(), closed.clone());
        thread::spawn(move || stream_pieces(&opened.built, &out, &closed));
    }
    let mut asked: HashMap<u32, Arc<AtomicBool>> = HashMap::new();
    while let Some(message) = frame(&mut incoming).await {
        match message {
            ToServer::Query { id, from, query } => {
                asked.retain(|_, cancelled| Arc::strong_count(cancelled) > 1);
                if asked.len() >= MOST_QUERIES || roots.open(path.as_bytes()).is_err() {
                    _ = out.send(ToApp::Failed { id }.frame()).await;
                    continue;
                }
                let cancelled = Arc::new(AtomicBool::new(false));
                asked.insert(id, cancelled.clone());
                let question = Question {
                    id,
                    from: from as usize,
                    asked: query,
                    cancelled,
                };
                let (indexes, opened, out) = (indexes.clone(), opened.clone(), out.clone());
                thread::spawn(move || {
                    let _ = rustix::process::nice(10);
                    let _permit = indexes.permits.take();
                    if answer(&opened, &question, &out).is_none() {
                        send(&out, ToApp::Failed { id: question.id });
                    }
                    release::freed_memory();
                });
            }
            ToServer::Cancel { id } => {
                if let Some(cancelled) = asked.get(&id) {
                    cancelled.store(true, Ordering::Relaxed);
                }
            }
            ToServer::Open { .. } => break,
        }
    }
    closed.store(true, Ordering::Relaxed);
    for cancelled in asked.values() {
        cancelled.store(true, Ordering::Relaxed);
    }
    writing.abort();
    debug!("{user} from {peer} closed the index of {path:?}");
}
