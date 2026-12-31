use std::{
    io::{self, IsTerminal, Write},
    path::PathBuf,
};

use anyhow::{Context, Result, bail, ensure};
use clap::{ArgGroup, Args, Parser, Subcommand};
use log::{LevelFilter, Log, Metadata, Record, warn};
use pulse_server::{
    Config, NewUser, Server, add_user, check_folders, check_new_user, give_back_large_blocks,
    hash_password, public_key, public_keys_in, read_settings, remove_user, save_settings,
};
use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};

struct Logger;

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.target().starts_with("pulse_server") || metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            eprintln!("{:<5} {}", record.level(), record.args());
        }
    }

    fn flush(&self) {}
}

/// Shares log folders over SSH. Nothing can be changed through it.
#[derive(Parser)]
#[command(
    name = "pulse-server",
    version,
    long_about = "\
Shares log folders over SSH. Nothing can be changed through it.

Run with no command to start the server. People connect with PulseReader, sftp or any \
other SFTP client, and can stream a log as it grows with: ssh host follow FILE",
    after_help = "\
Examples:
  pulse-server                                  start with /etc/pulse-server/config.toml
  pulse-server --config ./config.toml           start with other settings
  pulse-server --path /var/log/myapp            share only this folder, with everyone
  pulse-server check                            look for mistakes in the settings
  pulse-server user add alice --key-file alice.pub
  pulse-server user list

See a command's own help with: pulse-server help COMMAND, or pulse-server COMMAND --help"
)]
struct Options {
    #[command(subcommand)]
    command: Option<Command>,

    /// Settings file
    #[arg(
        long,
        value_name = "FILE",
        global = true,
        default_value = "/etc/pulse-server/config.toml"
    )]
    config: PathBuf,

    /// Use this address and port instead of the one in the settings
    #[arg(long, value_name = "ADDRESS")]
    listen: Option<String>,

    /// Share this folder instead of the ones in the settings (can be repeated)
    #[arg(long = "path", value_name = "FOLDER")]
    paths: Vec<PathBuf>,

    /// Log more
    #[arg(long)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Look for mistakes in the settings file
    #[command(
        long_about = "\
Look for mistakes in the settings file, without starting the server.

Checks that the file can be read, that every user has a way to sign in, that names aren't \
repeated and that password hashes are valid. Prints \"<file> is fine\" if so.",
        after_help = "\
Examples:
  pulse-server check
  pulse-server check --config ./config.toml"
    )]
    Check,

    /// Ask for a password and print the hash to put in the settings
    #[command(
        long_about = "\
Ask for a password and print the hash to put in a user's password_hash setting.

The password needs at least 12 characters. It's read from the terminal without being shown, \
or from standard input when it's piped. To add a user with a password in one step, use: \
pulse-server user add NAME --password",
        after_help = "\
Examples:
  pulse-server hash-password
  echo 'a long enough password' | pulse-server hash-password"
    )]
    HashPassword,

    /// Add, remove or list the users in the settings file
    #[command(
        subcommand,
        arg_required_else_help = true,
        long_about = "\
Add, remove or list the users in the settings file, without editing it by hand.

Changes keep the file's comments and layout, are checked before they're saved, and are \
saved all at once, so a mistake never leaves a broken file. The server reads its users \
when it starts, so restart it after a change. Editing /etc/pulse-server needs sudo.",
        after_help = "\
Examples:
  sudo pulse-server user add alice --key-file alice.pub
  sudo pulse-server user list
  sudo pulse-server user remove alice
  pulse-server user add alice --key-file alice.pub --config ./config.toml"
    )]
    User(UserCommand),
}

#[derive(Subcommand)]
enum UserCommand {
    /// Add a user. Give at least one way to sign in
    #[command(
        long_about = "\
Add a user to the settings file. Give at least one way to sign in: --key, --key-file, \
--authorized-keys or --password. Several can be combined.

Keys are checked before they're saved, so a private key or a mistyped line is refused. \
Without --folder, the user can read the shared folders from the paths setting.",
        after_help = "\
Examples:
  pulse-server user add alice --key-file alice.pub
  pulse-server user add bob --key \"ssh-ed25519 AAAA... bob@laptop\" --folder /srv/app/logs
  pulse-server user add deploy --authorized-keys /etc/pulse-server/deploy.keys
  pulse-server user add support --password"
    )]
    Add(AddUser),

    /// Remove a user
    #[command(
        long_about = "\
Remove a user from the settings file. The last user can't be removed, because the server \
needs at least one. Someone already connected stays connected until the server restarts.",
        after_help = "\
Example:
  pulse-server user remove alice"
    )]
    Remove {
        /// The user's name
        name: String,
    },
    /// List the users and how each one signs in
    #[command(
        long_about = "List the users in the settings file, how each one signs in, and which folders they can read.",
        after_help = "\
Example:
  pulse-server user list
  alice    1 key  (shared folders)
  deploy   keys in /etc/pulse-server/deploy.keys  (shared folders)
  support  password  (/srv/myapp/logs)"
    )]
    List,
}

#[derive(Args)]
#[command(group(
    ArgGroup::new("sign_in")
        .required(true)
        .multiple(true)
        .args(["keys", "key_files", "authorized_keys", "password"])
))]
struct AddUser {
    name: String,
    #[arg(long = "key", value_name = "KEY")]
    keys: Vec<String>,
    #[arg(long = "key-file", value_name = "FILE")]
    key_files: Vec<PathBuf>,
    #[arg(long, value_name = "FILE")]
    authorized_keys: Option<PathBuf>,
    #[arg(long)]
    password: bool,
    #[arg(long = "folder", value_name = "FOLDER")]
    folders: Vec<PathBuf>,
}

const RESTART: &str =
    "Restart the server to use the change, for example: sudo systemctl restart pulse-server";

fn new_user(add: AddUser) -> Result<NewUser> {
    let mut keys = add
        .keys
        .iter()
        .map(|key| public_key(key))
        .collect::<Result<Vec<_>>>()?;
    for file in &add.key_files {
        keys.extend(public_keys_in(file)?);
    }
    let authorized_keys = add.authorized_keys.map(std::path::absolute).transpose()?;
    if let Some(path) = authorized_keys.as_ref().filter(|path| !path.exists()) {
        eprintln!(
            "note: {} doesn't exist yet. {} can't sign in with keys until it does",
            path.display(),
            add.name
        );
    }
    let paths = add
        .folders
        .iter()
        .map(|folder| {
            let path = std::path::absolute(folder)?;
            ensure!(path.is_dir(), "{} isn't a folder", path.display());
            Ok(path)
        })
        .collect::<Result<Vec<_>>>()?;
    if !paths.is_empty() {
        check_folders(&paths)?;
    }
    let password_hash = add
        .password
        .then(|| hash_password(&new_password()?))
        .transpose()?;
    Ok(NewUser {
        name: add.name,
        keys,
        authorized_keys,
        password_hash,
        paths,
    })
}

fn new_password() -> Result<String> {
    let password = read_password("Password: ")?;
    if io::stdin().is_terminal() {
        ensure!(
            read_password("Again: ")? == password,
            "the passwords don't match"
        );
    }
    Ok(password)
}

fn users(options: &Options, command: UserCommand) -> Result<()> {
    if options.listen.is_some() || !options.paths.is_empty() {
        bail!(
            "--listen and --path are for running the server. To give a user their own folders, use --folder"
        );
    }
    let path = &options.config;
    let shown = path.display();
    match command {
        UserCommand::List => {
            let config = Config::read(path)?;
            let width = config
                .users
                .iter()
                .map(|user| user.name.len())
                .max()
                .unwrap_or(0);
            for user in &config.users {
                let mut ways = Vec::new();
                match user.keys.len() {
                    0 => {}
                    1 => ways.push("1 key".to_string()),
                    many => ways.push(format!("{many} keys")),
                }
                if let Some(file) = &user.authorized_keys {
                    ways.push(format!("keys in {}", file.display()));
                }
                if user.password_hash.is_some() {
                    ways.push("password".into());
                }
                let folders = user.paths.as_ref().map_or_else(
                    || "shared folders".to_string(),
                    |paths| {
                        let shown: Vec<_> = paths
                            .iter()
                            .map(|path| path.display().to_string())
                            .collect();
                        shown.join(", ")
                    },
                );
                println!("{:width$}  {}  ({folders})", user.name, ways.join(", "));
            }
        }
        UserCommand::Add(add) => {
            let text = read_settings(path)?;
            let current = text.as_deref().unwrap_or("");
            check_new_user(current, &add.name)?;
            let user = new_user(add)?;
            save_settings(path, &add_user(current, &user)?)?;
            if text.is_none() {
                println!("Made {shown} with the default settings");
            }
            println!("Added {} to {shown}. {RESTART}", user.name);
        }
        UserCommand::Remove { name } => {
            let text = read_settings(path)?
                .with_context(|| format!("there's no settings file at {shown}"))?;
            save_settings(path, &remove_user(&text, &name)?)?;
            println!("Removed {name} from {shown}. {RESTART}");
        }
    }
    Ok(())
}

fn read_password(prompt: &str) -> Result<String> {
    let input = io::stdin();
    let mut line = String::new();
    if input.is_terminal() {
        eprint!("{prompt}");
        io::stderr().flush()?;
        let before = tcgetattr(&input)?;
        let mut hidden = before.clone();
        hidden.local_modes.remove(LocalModes::ECHO);
        tcsetattr(&input, OptionalActions::Flush, &hidden)?;
        let read = input.read_line(&mut line);
        tcsetattr(&input, OptionalActions::Flush, &before)?;
        eprintln!();
        read?;
    } else {
        input.read_line(&mut line)?;
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut options = Options::parse();
    log::set_logger(&Logger).ok();
    log::set_max_level(if options.verbose {
        LevelFilter::Debug
    } else {
        LevelFilter::Info
    });
    let command = options.command.take();
    match command {
        Some(Command::HashPassword) => {
            println!("{}", hash_password(&read_password("Password: ")?)?);
            return Ok(());
        }
        Some(Command::User(command)) => return users(&options, command),
        _ => {}
    }
    let path = options.config;
    let mut config = Config::read(&path)?;
    if let Some(listen) = options.listen {
        config.listen = listen;
    }
    if !options.paths.is_empty() {
        config.paths = options.paths;
        for user in &mut config.users {
            user.paths = None;
        }
    }
    if matches!(command, Some(Command::Check)) {
        println!("{} is fine", path.display());
        return Ok(());
    }
    if rustix::process::geteuid().is_root() {
        warn!("running as root, so every file in the shared folders can be read");
    }
    give_back_large_blocks();
    Server::bind(&config).await?.run().await
}
