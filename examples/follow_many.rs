use std::{path::PathBuf, sync::Arc};

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use russh::{
    ChannelMsg, client,
    keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, load_secret_key},
};

#[derive(Parser)]
struct Options {
    destination: String,
    #[arg(required = true)]
    files: Vec<String>,
    #[arg(short, long, default_value_t = 2222)]
    port: u16,
    #[arg(short = 'i', long, value_name = "FILE")]
    key: PathBuf,
    #[arg(short = 'n', long, default_value_t = 10)]
    lines: u64,
    #[arg(long, value_name = "SHA256:...")]
    fingerprint: Option<String>,
}

struct Client {
    fingerprint: Option<String>,
}

impl client::Handler for Client {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            bail!("the server sent a certificate, which this example doesn't check");
        };
        let seen = key.fingerprint(HashAlg::Sha256).to_string();
        match &self.fingerprint {
            Some(wanted) if *wanted == seen => Ok(true),
            Some(wanted) => bail!("the server's host key is {seen}, not {wanted}. Not connecting"),
            None => {
                eprintln!("warning: trusting the server's host key {seen} without checking it");
                Ok(true)
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let options = Options::parse();
    ensure!(
        options.files.len() <= 8,
        "the server allows 8 files per connection. Open a second connection for more"
    );
    let (user, host) = options
        .destination
        .split_once('@')
        .context("give the destination as USER@HOST")?;
    let key = load_secret_key(&options.key, None)
        .with_context(|| format!("couldn't read the key {}", options.key.display()))?;

    let handler = Client {
        fingerprint: options.fingerprint.clone(),
    };
    let mut session = client::connect(Arc::default(), (host, options.port), handler)
        .await
        .with_context(|| format!("couldn't connect to {host}:{}", options.port))?;
    let hash = key.algorithm().is_rsa().then_some(HashAlg::Sha256);
    let signed_in = session
        .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
        .await?;
    ensure!(signed_in.success(), "the server refused the key for {user}");
    eprintln!(
        "signed in as {user}; following {} files",
        options.files.len()
    );

    let mut streams = Vec::new();
    for file in &options.files {
        let channel = session
            .channel_open_session()
            .await
            .with_context(|| format!("the server wouldn't open a channel for {file}"))?;
        // The command is parsed like a shell would, so quote the path in case it has spaces.
        let path = shlex::try_quote(file).with_context(|| format!("can't send {file:?}"))?;
        channel
            .exec(true, format!("follow -n {} {path}", options.lines))
            .await?;
        streams.push(tokio::spawn(read(channel, file.clone())));
    }

    tokio::select! {
        _ = futures_all(streams) => eprintln!("every stream has ended"),
        _ = tokio::signal::ctrl_c() => eprintln!("stopping"),
    }
    session
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await
        .ok();
    Ok(())
}

async fn read(mut channel: russh::Channel<client::Msg>, file: String) {
    let name = file.rsplit('/').next().unwrap_or(&file).to_string();
    let mut partial = Vec::new();
    while let Some(message) = channel.wait().await {
        match message {
            // Data can stop mid-line, so keep any unfinished line.
            ChannelMsg::Data { data } => {
                partial.extend_from_slice(&data);
                while let Some(end) = partial.iter().position(|&byte| byte == b'\n') {
                    let line: Vec<u8> = partial.drain(..=end).collect();
                    print!("[{name}] {}", String::from_utf8_lossy(&line));
                }
            }
            ChannelMsg::ExtendedData { data, ext: 1 } => {
                eprint!("[{name}] {}", String::from_utf8_lossy(&data));
            }
            ChannelMsg::Failure => {
                eprintln!("[{name}] the server refused to follow it");
                break;
            }
            ChannelMsg::ExitStatus { exit_status } if exit_status != 0 => {
                eprintln!("[{name}] stopped (exit status {exit_status})");
            }
            ChannelMsg::Close | ChannelMsg::Eof => break,
            _ => {}
        }
    }
}

async fn futures_all(streams: Vec<tokio::task::JoinHandle<()>>) {
    for stream in streams {
        _ = stream.await;
    }
}
