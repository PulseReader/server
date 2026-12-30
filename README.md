<p align="center">
  <img src="docs/logo.svg" alt="PulseReader logo" width="96">
</p>

<h1 align="center">pulse-server</h1>

<p align="center">A small SSH server that lets people read log files and do nothing else.</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/PulseReader/pulse_app/main/docs/ssh.png" alt="PulseReader's form for connecting to a server over SSH" width="80%">
</p>

[PulseReader](https://github.com/PulseReader/pulse_app), `sftp` or any other SFTP client can connect to it. For large logs, it can also index and search them on the server for PulseReader.

It runs beside the normal SSH server on its own port. Its users are listed in its own settings file, so nobody needs an account on the machine.

## Try it on your computer

To use a ready-made download instead of building, see [Install on a Linux server](#install-on-a-linux-server).

Building needs Rust 1.89 or newer and a C compiler. Cargo also fetches `pulse_core` and `pulse_parser` from GitHub over SSH, so you need access to them. If it can't sign in, put `CARGO_NET_GIT_FETCH_WITH_CLI=true` before the command to use your own Git and SSH settings.

```sh
cargo build --release
mkdir -p /tmp/pulse/log && echo "hello" > /tmp/pulse/log/app.log
```

Save this as `/tmp/pulse/config.toml`, with your own public key:

```toml
listen = "127.0.0.1:2222"
host_key = "/tmp/pulse/host_key"
paths = ["/tmp/pulse/log"]

[[user]]
name = "me"
keys = ["ssh-ed25519 AAAA... me@laptop"]
```

Start the server:

```sh
./target/release/pulse-server --config /tmp/pulse/config.toml
```

Then connect from another terminal:

```sh
sftp -P 2222 me@127.0.0.1
```

[TEST_GUIDE.md](TEST_GUIDE.md) goes through streaming, SFTP, users and limits step by step.

## Streaming a log as it grows

`follow` sends new lines as soon as they're written, like `tail -F`:

```sh
ssh -p 2222 me@127.0.0.1 follow /tmp/pulse/log/app.log
```

It starts with the last 10 lines. `-n 50` shows more, up to 10,000, and `-n 0` shows only new lines. `--offset BYTES` starts at a byte instead, so a client that loses its connection can carry on where it stopped. When the log is rotated, `follow` finishes the old file and moves on to the new one. When it's truncated, it starts again from the beginning. Notes about both go to stderr; the log itself goes to stdout.

`follow` can read exactly what SFTP can and nothing else. Every other command is still refused, and there's still no shell. It counts toward the limit of 8 channels per connection.

To have something to follow, this keeps writing lines to a log, and rotates it every 10 lines:

```sh
cargo run --example log_writer -- /tmp/pulse/log/app.log --rotate-every 10
```

## Large logs

PulseReader can ask the server to index a large log, so it can scroll, filter and search it without downloading the whole file. It asks when:

- the log is 100 MB or more and isn't compressed,
- all of it is loaded, not only the latest lines, and
- its lines carry a date.

The index records, for each block of a few hundred lines, where the block is in the file, its time range, how many lines of each level it has, and where each warning, error and fatal line starts. Searches run on the server, and PulseReader downloads only the parts it shows. A search on fields alone, such as `status>=500`, also keeps their values in a temporary database, so the next one is quicker.

- Nothing is written next to the log.
- Users who open the same file with the same format settings share one index.
- If the log has grown, the index is extended the next time it's opened, unless the server is busy. A truncated or rewritten log is indexed again.
- An index is dropped `index_keep_minutes` after its last user leaves, sooner if indexes use too much memory, and when the server restarts.

A busy server turns down a new index, and PulseReader reads the log the usual way. The load check reads Linux's `/proc`, so on macOS only `index_below_load = 0`, which turns indexing off, has an effect.

PulseReader talks to the index through its own SSH subsystem, `pulse-index`. The messages are defined in `pulse_core`. Other SFTP clients don't use it.

## Signing in

| In PulseReader | What the server needs |
| --- | --- |
| SSH agent | The public key, in `keys` or `authorized_keys` |
| Key file | The public key, in `keys` or `authorized_keys` |
| Password | `password_hash` |

SSH agent and Key file look the same to a server: both prove that the person holds a private key. The key and its passphrase never leave their computer.

Make a password hash with `pulse-server hash-password`. It asks for a password of at least 12 characters and prints the hash to put in `password_hash`. Passwords are only offered when at least one user has one. After 10 wrong passwords, an address can't use passwords for 10 minutes; keys still work.

Old RSA signatures that use SHA-1 are refused. RSA keys themselves work.

## Adding users

Users can be added and removed from the command line, without editing the settings file by hand:

```sh
sudo pulse-server user add alice --key-file alice.pub
sudo pulse-server user add bob --key "ssh-ed25519 AAAA... bob@laptop" --folder /srv/app/logs
sudo pulse-server user add deploy --authorized-keys /etc/pulse-server/deploy.keys
sudo pulse-server user add support --password
sudo pulse-server user list
sudo pulse-server user remove bob
```

Give at least one way to sign in. `--folder` gives the user their own folders instead of the shared ones, and can be repeated, like `--key` and `--key-file`. Keys are checked before they're saved, so a private key or a mistyped line is refused. `--password` asks for the password twice, without showing it.

Changes keep the file's comments and layout, are checked the same way the server checks the file, and are saved all at once, so a mistake never leaves a broken file. The server reads its users when it starts, so restart it after a change: `sudo systemctl restart pulse-server`. Use `--config FILE` for a settings file other than `/etc/pulse-server/config.toml`; if it doesn't exist yet, `user add` makes it.

Every command explains itself: `pulse-server --help`, `pulse-server help user add`, or `pulse-server user add --help`.

## Settings

| Setting | Default | |
| --- | --- | --- |
| `listen` | `0.0.0.0:2222` | Address and port |
| `host_key` | `/var/lib/pulse-server/host_key` | Made on the first start if it's missing. Other users must not be able to read it |
| `paths` | `["/var/log"]` | Folders everyone can read |
| `max_connections` | `64` | Most connections at once. One address (or IPv6 /64) can have at most 4 that haven't signed in yet, and each has 60 seconds to sign in |
| `index_below_load` | `50` | A new index is started only while load per processor core and memory use are both under this percentage. `0` turns indexing off |
| `index_memory_mb` | `64` | Once the indexes hold this much, unused ones are dropped and no new one is started |
| `index_keep_minutes` | `10` | How long an index is kept after its last user leaves |

Each `[[user]]` has a `name` and at least one way to sign in:

| Setting | |
| --- | --- |
| `keys` | A list of public keys |
| `authorized_keys` | A file of public keys, one per line. It's read at every sign-in, so adding or removing a key needs no restart. Someone already connected stays connected. It's ignored if other users can change it |
| `password_hash` | From `pulse-server hash-password` |
| `paths` | Folders for this user, instead of the shared ones |

`--path FOLDER` shares that folder with every user instead of the ones in the settings, and can be repeated. `--listen ADDRESS` replaces `listen`, and `--verbose` logs more. `pulse-server check` looks for mistakes in the settings file. [config.example.toml](config.example.toml) is a sample file with several users.

Lines with options, such as `from="10.0.0.1" ssh-ed25519 ...`, are skipped, so a restricted key is never treated as an unrestricted one.

## Install on a Linux server

No Rust or compiler needed. On the server, run:

```sh
curl -fsSL https://raw.githubusercontent.com/PulseReader/server/main/install.sh | sudo sh
```

It downloads the latest release for the server's processor (x86_64 or arm64), checks the download, puts `pulse-server` in `/usr/local/bin` and sets up the `pulse-server` service. It needs glibc 2.17 or newer, so it runs on most distributions but not on Alpine.

Then add the first user, with their public key in `alice.pub`, and start the service:

```sh
sudo pulse-server user add alice --key-file alice.pub
sudo systemctl enable --now pulse-server
sudo journalctl -u pulse-server
```

To update, run the first command again. It restarts the service if it's running and leaves your settings alone. For a particular version, use `sudo VERSION=0.1.0 sh` in place of `sudo sh`.

Without `sudo` it installs into `~/.local/bin` and sets up no service. It works on macOS too. The same files are on the [releases page](https://github.com/PulseReader/server/releases).

`user add` makes `/etc/pulse-server/config.toml` with the default settings, which share `/var/log`. To share other folders, add a `paths` line above the first `[[user]]` and restart the service.

Allow port 2222 in the firewall, from your own network or VPN only if you can.

The log prints the host key's fingerprint. Compare it with the one PulseReader shows on the first connection.

The service runs as its own user, in the `adm` group, which can read most of `/var/log` on Debian and Ubuntu. On other systems, or for a log it can't open, give the user access:

```sh
sudo setfacl -R -m u:pulse-server:rX /var/log/myapp
sudo setfacl -R -d -m u:pulse-server:rX /var/log/myapp
```

The service can't see `/home`, so keep an `authorized_keys` file in `/etc/pulse-server`.

## What it allows

- Listing folders and reading ordinary files inside the shared folders, including following and indexing them.
- Links that point inside the shared folders work. If `/var/log/containers` links to `/var/lib/docker/containers`, add that folder to `paths` too.

`/` itself can't be shared. Everything else is refused: changing, creating, renaming or deleting files, running commands other than `follow`, opening a shell, `scp` in its old mode, and forwarding ports, sockets, X11 or an agent.

Every sign-in, refused sign-in, opened file, stream and index is written to its log with the user and address. Passwords and file contents never are.

## Tests

```sh
cargo test
```

They start the server on a free port and connect to it over SSH.
