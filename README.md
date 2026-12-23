# pulse-server

A small SSH server that lets people read log files and do nothing else. PulseReader, `sftp` or any other SFTP client can connect to it.

It runs beside the normal SSH server on its own port. Its users are listed in its own settings file, so nobody needs an account on the machine.

## Try it on your computer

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

```sh
./target/release/pulse-server --config /tmp/pulse/config.toml
sftp -P 2222 me@127.0.0.1
```

## Streaming a log as it grows

`follow` sends new lines as soon as they're written, like `tail -F`:

```sh
ssh -p 2222 me@127.0.0.1 follow /tmp/pulse/log/app.log
```

It starts with the last 10 lines. `-n 50` shows more, and `-n 0` shows only new lines. `--offset BYTES` starts at a byte instead, so a client that loses its connection can carry on where it stopped. When the log is rotated, `follow` finishes the old file and moves on to the new one. When it's truncated, it starts again from the beginning. Notes about both go to stderr; the log itself goes to stdout.

`follow` can read exactly what SFTP can and nothing else. Every other command is still refused, and there's still no shell. It counts toward the limit of 8 channels per connection.

## Signing in

| In PulseReader | What the server needs |
| --- | --- |
| SSH agent | The public key, in `keys` or `authorized_keys` |
| Key file | The public key, in `keys` or `authorized_keys` |
| Password | `password_hash` |

SSH agent and Key file look the same to a server: both prove that the person holds a private key. The key and its passphrase never leave their computer.

Make a password hash with `pulse-server hash-password`. It asks for a password of at least 12 characters and prints the line to put in the settings. Passwords are only offered when at least one user has one. After 10 wrong passwords, an address can't use passwords for 10 minutes; keys still work.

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
| `host_key` | `/var/lib/pulse-server/host_key` | Made on the first start if it's missing |
| `paths` | `["/var/log"]` | Folders everyone can read |
| `max_connections` | `64` | One address (or IPv6 /64) can have at most 4 connections that haven't signed in yet, and each connection has 60 seconds to sign in |

Each `[[user]]` has a `name` and at least one way to sign in:

| Setting | |
| --- | --- |
| `keys` | A list of public keys |
| `authorized_keys` | A file of public keys, one per line. It's read at every sign-in, so adding or removing a key needs no restart. Someone already connected stays connected |
| `password_hash` | From `pulse-server hash-password` |
| `paths` | Folders for this user, instead of the shared ones |

`--path FOLDER` shares that folder with every user instead of the ones in the settings, and can be repeated. `--listen` works the same way. `pulse-server check` looks for mistakes in the settings file.

Lines with options, such as `from="10.0.0.1" ssh-ed25519 ...`, are skipped, so a restricted key is never treated as an unrestricted one.

## Install on a Linux server

Build it on the server, or on a machine with the same processor and a Linux version that isn't newer.

```sh
sudo useradd --system --shell /usr/sbin/nologin pulse-server
sudo install -m 755 target/release/pulse-server /usr/local/bin/
sudo install -d -m 755 /etc/pulse-server
sudo install -m 640 -g pulse-server deploy/config.toml /etc/pulse-server/
sudo install -m 644 my-key.pub /etc/pulse-server/prashant.keys
sudo install -m 644 deploy/pulse-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pulse-server
sudo journalctl -u pulse-server
```

Change the user in `/etc/pulse-server/config.toml` first. Then allow port 2222 in the firewall, from your own network or VPN only if you can.

The log prints the host key's fingerprint. Compare it with the one PulseReader shows on the first connection.

The service runs as its own user, in the `adm` group, which can read most of `/var/log` on Debian and Ubuntu. On other systems, or for a log it can't open, give the user access:

```sh
sudo setfacl -R -m u:pulse-server:rX /var/log/myapp
sudo setfacl -R -d -m u:pulse-server:rX /var/log/myapp
```

The service can't see `/home`, so keep key files in `/etc/pulse-server`.

## What it allows

- Listing folders and reading ordinary files inside the shared folders.
- Following links that stay inside the shared folders. If `/var/log/containers` links to `/var/lib/docker/containers`, add that folder to `paths` too.

Everything else is refused: changing, creating, renaming or deleting files, running commands, opening a shell, `scp` in its old mode, and forwarding ports, sockets, X11 or an agent.

Every sign-in, refused sign-in and opened file is written to its log with the user and address. Passwords and file contents never are.

## Tests

```sh
cargo test
```

They start the server on a free port and connect to it over SSH.
