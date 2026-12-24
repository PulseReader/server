use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    thread::sleep,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use clap::Parser;

#[derive(Parser)]
struct Options {
    path: PathBuf,
    #[arg(long, default_value_t = 200)]
    min_ms: u64,
    #[arg(long, default_value_t = 2000)]
    max_ms: u64,
    #[arg(long)]
    count: Option<u64>,
    /// Rotate the log after this many lines, like logrotate. 0 turns rotation off
    #[arg(long, default_value_t = 40_000)]
    rotate_every: u64,
    /// How many rotated files to keep (app.log.1 … app.log.N)
    #[arg(long, default_value_t = 3)]
    keep: u32,
}

struct Random(u64);

impl Random {
    fn new() -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |time| time.as_nanos() as u64);
        Self(seed | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn between(&mut self, low: u64, high: u64) -> u64 {
        low + self.next() % (high - low + 1)
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.next() as usize % items.len()]
    }
}

fn timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = now.as_secs();
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60,
        now.subsec_millis()
    )
}

fn line(random: &mut Random, number: u64) -> String {
    let level = match random.between(1, 100) {
        1..=70 => "INFO ",
        71..=85 => "DEBUG",
        86..=95 => "WARN ",
        _ => "ERROR",
    };
    let message = match level {
        "WARN " => format!(
            "{} took {}ms, longer than expected",
            random.pick(&["database query", "cache lookup", "payment API call"]),
            random.between(800, 5000)
        ),
        "ERROR" => random
            .pick(&[
                "connection to database lost, retrying",
                "payment API returned 503",
                "couldn't parse request body",
                "worker crashed, restarting",
            ])
            .to_string(),
        _ => format!(
            "{} {} {} {}ms user={}",
            random.pick(&["GET", "GET", "GET", "POST", "PUT", "DELETE"]),
            random.pick(&[
                "/",
                "/api/orders",
                "/api/users",
                "/login",
                "/health",
                "/api/cart"
            ]),
            random.pick(&["200", "200", "200", "201", "204", "304", "404"]),
            random.between(2, 400),
            random.pick(&["alice", "bob", "carol", "dave", "-"])
        ),
    };
    format!("{} {level} [#{number}] {message}\n", timestamp())
}

fn numbered(path: &Path, number: u32) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{number}"));
    PathBuf::from(name)
}

/// Rotates like logrotate: app.log.1 becomes app.log.2 and so on, the oldest
/// past `keep` is removed, and app.log becomes app.log.1. The next write
/// creates a fresh app.log.
fn rotate(path: &Path, keep: u32) -> Result<()> {
    let keep = keep.max(1);
    let oldest = numbered(path, keep);
    if oldest.exists() {
        fs::remove_file(&oldest)
            .with_context(|| format!("couldn't remove {}", oldest.display()))?;
    }
    for number in (1..keep).rev() {
        let from = numbered(path, number);
        if from.exists() {
            let to = numbered(path, number + 1);
            fs::rename(&from, &to).with_context(|| {
                format!("couldn't rename {} to {}", from.display(), to.display())
            })?;
        }
    }
    let first = numbered(path, 1);
    fs::rename(path, &first).with_context(|| {
        format!("couldn't rename {} to {}", path.display(), first.display())
    })?;
    Ok(())
}

fn main() -> Result<()> {
    let options = Options::parse();
    ensure!(
        options.min_ms <= options.max_ms,
        "--min-ms must not be more than --max-ms"
    );
    let shown = options.path.display();
    let mut random = Random::new();
    eprintln!(
        "adding lines to {shown} every {}–{} ms. Stop with Ctrl-C",
        options.min_ms, options.max_ms
    );
    let last = options.count.unwrap_or(u64::MAX);
    for number in 1..=last {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&options.path)
            .with_context(|| format!("couldn't open {shown}"))?;
        file.write_all(line(&mut random, number).as_bytes())
            .with_context(|| format!("couldn't write to {shown}"))?;
        drop(file);
        if options.rotate_every > 0 && number % options.rotate_every == 0 {
            rotate(&options.path, options.keep)?;
            eprintln!(
                "rotated {shown} after {} lines ({number} in all)",
                options.rotate_every
            );
        }
        if number < last {
            sleep(Duration::from_millis(
                random.between(options.min_ms, options.max_ms),
            ));
        }
    }
    eprintln!("added {last} lines");
    Ok(())
}
