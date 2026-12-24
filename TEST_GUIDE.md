# Testing pulse-server locally

How to try everything pulse-server does on your own computer: streaming logs with `follow`, reading files over SFTP, the read-only rules, signing in, managing users, the limits and the command-line options. These steps work on macOS and Linux.

You'll use three terminals: one runs the server, one writes to a log, and one connects to the server.

Run every command from the `server` folder, unless a step says otherwise.

| Step | What it covers |
| --- | --- |
| [1. Set up](#1-set-up-a-test-folder-once) | Test folder, key and settings |
| [2. Start the server](#2-terminal-1-start-the-server) | Running it with logging |
| [3. Shortcuts](#3-shortcuts-for-the-other-terminals) | Shell functions used in the rest of the guide |
| [4–6. Streaming](#4-terminal-2-stream-the-log) | `follow`, rotation, truncation and its options |
| [7. Reading over SFTP](#7-reading-files-over-sftp) | Listing and downloading |
| [8. Read-only](#8-nothing-can-be-changed) | Deleting, uploading and renaming are refused |
| [9. Staying inside the folders](#9-nothing-outside-the-shared-folders) | Paths, symlinks and pipes |
| [10. Only file access](#10-only-file-access-no-shell-no-forwarding) | No shell, commands or port forwarding |
| [11. Managing users](#11-manage-users) | `user add`, `user list`, `user remove` |
| [12. Signing in](#12-signing-in) | Passwords, blocking guesses, key files, old RSA |
| [13. Limits](#13-limits) | Sign-in time, connections, channels |
| [14. Host key](#14-the-host-key) | Made once, kept, protected |
| [15. Server options](#15-server-options) | `--listen`, `--path`, `check`, `hash-password` |
| [16. Automated tests](#16-run-the-automated-tests) | `cargo test` |

## 1. Set up a test folder (once)

```sh
cargo build

mkdir -p /tmp/pulse/log/nginx /tmp/pulse/private
printf 'line 1\nline 2\nline 3\n' > /tmp/pulse/log/app.log
echo "GET /" > /tmp/pulse/log/nginx/access.log
echo "nobody should see this" > /tmp/pulse/private/secret

# A key used only for this test, so your own keys stay out of it
ssh-keygen -q -t ed25519 -N "" -f /tmp/pulse/key

cat > /tmp/pulse/config.toml <<EOF
listen = "127.0.0.1:2222"
host_key = "/tmp/pulse/host_key"
paths = ["/tmp/pulse/log"]
EOF

# Add a user who signs in with that key
./target/debug/pulse-server user add me --key-file /tmp/pulse/key.pub --config /tmp/pulse/config.toml

./target/debug/pulse-server check --config /tmp/pulse/config.toml
```

The last line should print `/tmp/pulse/config.toml is fine`.

`/tmp/pulse/log` is the shared folder. `/tmp/pulse/private` is outside it, so nobody should be able to read `secret`.

## 2. Terminal 1: start the server

```sh
./target/debug/pulse-server --config /tmp/pulse/config.toml --verbose
```

Leave it running. Sign-ins, refusals, streams and disconnects show up here, and many steps below tell you what to look for in this log.

To restart it (some steps need that): press Ctrl-C, then run the same command again.

## 3. Shortcuts for the other terminals

The rest of the guide uses these shell functions. Paste them into each terminal where you run the commands:

```sh
# ssh to the test server with any key and user: pssh -i KEY USER@127.0.0.1 [COMMAND]
pssh() { ssh -p 2222 -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$@"; }

# ssh as the user "me": pulse [COMMAND]
pulse() { pssh -i /tmp/pulse/key me@127.0.0.1 "$@"; }

# sftp as the user "me": psftp [OPTIONS]
psftp() { sftp -P 2222 -i /tmp/pulse/key -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$@" me@127.0.0.1; }
```

The `-o` options skip saving this test server's host key into your `~/.ssh/known_hosts`, and stop ssh from trying your own keys or asking for a password.

`pulse` and `psftp` add the host for you, so anything after them is the command to run. When a step needs extra ssh options, such as `-N` or `-L`, it uses `pssh` with the options before the host, because ssh treats everything after the host as the command.

## 4. Terminal 2: stream the log

```sh
pulse follow /tmp/pulse/log/app.log
```

You should see the three lines, and then it waits. Terminal 1 shows `me from 127.0.0.1:… is following "/tmp/pulse/log/app.log"`.

## 5. Terminal 3: write to the log and watch terminal 2

Add one line:

```sh
echo "hello $(date +%T)" >> /tmp/pulse/log/app.log
```

Or run the log writer, which adds realistic made-up lines (requests, warnings, errors) at random intervals until you press Ctrl-C:

```sh
cargo run --example log_writer -- /tmp/pulse/log/app.log
```

| Option | What it does | Default |
| --- | --- | --- |
| `--min-ms` | Shortest wait between lines, in milliseconds | 200 |
| `--max-ms` | Longest wait between lines, in milliseconds | 2000 |
| `--count` | Stop after this many lines | runs until Ctrl-C |
| `--rotate-every` | Rotate the log after this many lines (`app.log` → `app.log.1`, older ones shift up). `0` turns it off | 40000 |
| `--keep` | How many rotated files to keep | 3 |

To see rotation quickly, write lines with no wait: `cargo run --example log_writer -- /tmp/pulse/log/app.log --min-ms 0 --max-ms 0`. It rotates after line 40,000 and says so on stderr.

For a burst of fast lines, try `--min-ms 10 --max-ms 100`. It opens the file again for each line, so it keeps writing to the new file when you rotate or truncate the log below, like a real app would.

Or add a line every second with a plain shell loop (stop it with Ctrl-C):

```sh
while true; do echo "request $(date +%T)" >> /tmp/pulse/log/app.log; sleep 1; done
```

Rotate the log, like logrotate does. Terminal 2 should note on stderr that the file was replaced, then keep streaming the new file:

```sh
mv /tmp/pulse/log/app.log /tmp/pulse/log/app.log.1
echo "fresh file" > /tmp/pulse/log/app.log
```

Truncate it in place, like logrotate's `copytruncate` option. Terminal 2 should note that it was truncated, and start again from the beginning:

```sh
: > /tmp/pulse/log/app.log
echo "after truncate" >> /tmp/pulse/log/app.log
```

Stop the stream in terminal 2 with Ctrl-C. Terminal 1 shows that it disconnected.

## 6. More `follow` options

| Command | What should happen |
| --- | --- |
| `pulse follow -n 0 /tmp/pulse/log/app.log` | Shows only new lines |
| `pulse follow -n 50 /tmp/pulse/log/app.log` | Shows the last 50 lines first |
| `pulse follow --offset 7 /tmp/pulse/log/app.log` | Starts at byte 7 |
| `pssh -i /tmp/pulse/key -n me@127.0.0.1 follow /tmp/pulse/log/app.log` | Keeps streaming even though ssh's input is closed (`-n`) |
| `pulse follow --help` | Prints the usage |
| `pulse follow -n 1 --offset 2 /tmp/pulse/log/app.log` | Refused: use one or the other |
| `pulse follow /tmp/pulse/log/missing.log` | Refused: no such file |
| `pulse follow /tmp/pulse/log` | Refused: it's a folder, not a file |
| `pulse follow /tmp/pulse/private/secret` | Refused: it's outside the shared folder |

### Several files over one connection

Each file gets its own session (channel) on one SSH connection, up to 8 files. The `follow_many` example does what an app would do: it signs in once, opens a session per file, and prints each line marked with its file's name:

```sh
cargo run --example follow_many -- -p 2222 -i /tmp/pulse/key me@127.0.0.1 \
    /tmp/pulse/log/app.log /tmp/pulse/log/nginx/access.log
```

Write to either file from terminal 3, and its lines appear as `[app.log] …` or `[access.log] …`. Terminal 1 shows one `signed in` line and one `is following` line per file. Add `--fingerprint SHA256:…`, copied from terminal 1's `listening on` line, to check the server's host key as well.

To do the same with plain `ssh`, share one connection with `-M -S` as in step 13, and run each `follow` with `-S`.

## 7. Reading files over SFTP

Open an SFTP session:

```sh
psftp
```

Try these inside it:

| Command | What should happen |
| --- | --- |
| `pwd` | Shows `/tmp/pulse/log`, the first shared folder |
| `ls -l` | Lists `app.log` and the `nginx` folder, with sizes and dates |
| `cd nginx` then `ls` | Shows `access.log` |
| `cd ..` | Back in the shared folder |
| `get app.log /tmp/pulse/copy.log` | Downloads it. Check with `cat /tmp/pulse/copy.log` in another terminal |
| `exit` | Ends the session |

A symlink that stays inside the shared folder works like the file it points to:

```sh
ln -s app.log /tmp/pulse/log/current.log
echo 'get current.log /tmp/pulse/current-copy.log' | psftp -b -
```

PulseReader reads files this same way, and can also follow a log by reading again from where it stopped.

## 8. Nothing can be changed

Run each of these inside `psftp`. Every one is refused with `Permission denied`, and the files stay as they were:

| Command | What it tries |
| --- | --- |
| `rm app.log` | Delete a file |
| `put /tmp/pulse/key.pub up.pub` | Upload a file |
| `mkdir newdir` | Make a folder |
| `rmdir nginx` | Delete a folder |
| `rename app.log moved.log` | Rename a file |
| `chmod 777 app.log` | Change permissions |
| `ln -s app.log link` | Make a link |

To run them all at once and see each answer, use batch mode. The `-` before each command lets the batch go on after a refusal:

```sh
printf -- '-rm app.log\n-put /tmp/pulse/key.pub up.pub\n-mkdir newdir\n-rmdir nginx\n-rename app.log moved.log\n-chmod 777 app.log\n-ln -s app.log link\n' > /tmp/pulse/changes
psftp -b /tmp/pulse/changes
ls /tmp/pulse/log     # nothing new, nothing missing
```

## 9. Nothing outside the shared folders

Make a symlink that points out of the shared folder, and a named pipe:

```sh
ln -s /tmp/pulse/private/secret /tmp/pulse/log/sneaky
mkfifo /tmp/pulse/log/pipe
```

Then inside `psftp`:

| Command | What should happen |
| --- | --- |
| `ls /etc` | Refused: `not found` |
| `cd ..` | Refused: `Permission denied` |
| `get ../private/secret /tmp/pulse/x` | Refused: `not found` |
| `get /tmp/pulse/private/secret /tmp/pulse/x` | Refused: `not found` |
| `get sneaky /tmp/pulse/x` | Refused: `Permission denied`. The link leads outside the folder |
| `get pipe /tmp/pulse/x` | Refused at once: `not a regular file`. The server doesn't hang waiting on the pipe |

The same goes for `follow`:

```sh
pulse follow /tmp/pulse/log/sneaky       # refused: not allowed
pulse follow /tmp/pulse/log/pipe         # refused, at once
```

Remove them when you're done: `rm /tmp/pulse/log/sneaky /tmp/pulse/log/pipe`.

## 10. Only file access: no shell, no forwarding

| Command | What should happen |
| --- | --- |
| `pulse` | Refused: `shell request failed` |
| `pssh -tt -i /tmp/pulse/key me@127.0.0.1` | Refused: `PTY allocation request failed` |
| `pulse id` | Refused: `exec request failed`. Only `follow` runs |
| `pulse ls /` | Refused: `exec request failed` |
| `pssh -i /tmp/pulse/key -N -o ExitOnForwardFailure=yes -R 18081:127.0.0.1:22 me@127.0.0.1` | Refused: `remote port forwarding failed` |

Local port forwarding and SOCKS are refused too. Start one in the background, try to use it, then stop it:

```sh
pssh -i /tmp/pulse/key -N -L 18080:127.0.0.1:2222 me@127.0.0.1 & sleep 1
nc -w 2 127.0.0.1 18080 </dev/null; echo "got nothing: forwarding is refused"
kill $!

pssh -i /tmp/pulse/key -N -D 18082 me@127.0.0.1 & sleep 1
curl -s -m 3 --socks5 127.0.0.1:18082 http://127.0.0.1:2222/; echo "curl failed with $?: forwarding is refused"
kill $!
```

## 11. Manage users

Stop the server first (Ctrl-C in terminal 1), since it reads its users when it starts. Then:

```sh
P="./target/debug/pulse-server"
C="/tmp/pulse/config.toml"

$P user list --config $C          # shows: me  1 key  (shared folders)
$P user add support --password --config $C    # asks for a password twice (12+ characters)
ssh-keygen -q -t ed25519 -N "" -f /tmp/pulse/bob
$P user add bob --key-file /tmp/pulse/bob.pub --folder /tmp/pulse/log/nginx --config $C
$P user list --config $C
```

Start the server again. Terminal 1 shows which folders each user can read. `bob` can only see `/tmp/pulse/log/nginx`:

```sh
pssh -i /tmp/pulse/bob bob@127.0.0.1 follow /tmp/pulse/log/nginx/access.log    # works
pssh -i /tmp/pulse/bob bob@127.0.0.1 follow /tmp/pulse/log/app.log             # refused: not one of bob's folders
```

Mistakes are refused and leave the file unchanged:

| Command | What should happen |
| --- | --- |
| `$P user add bob --key-file /tmp/pulse/bob.pub --config $C` | Refused: bob is already a user |
| `$P user add carol --config $C` | Refused: no way to sign in was given |
| `$P user add carol --key-file /tmp/pulse/bob --config $C` | Refused: that's the private key, not the `.pub` file |
| `$P user add carol --key "ssh-ed25519 junk" --config $C` | Refused: not a public key |
| `$P user add "c d" --password --config $C` | Refused before asking for a password: not a valid name |
| `$P user add carol --key-file /tmp/pulse/bob.pub --folder /no/such --config $C` | Refused: not a folder |
| `$P user remove nobody --config $C` | Refused: there's no such user |

Every command has its own help:

```sh
$P --help
$P help user
$P user add --help
$P user remove -h
```

Keep `support` and `bob` for the next step. Section 17 removes them.

## 12. Signing in

These use `$P` and `$C` from step 11. In a new terminal, set them again first.

### Passwords are offered only when someone has one

`ssh -v` shows which ways of signing in the server offers. With `support` added in step 11, it offers both:

```sh
ssh -v -p 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    nobody@127.0.0.1 2>&1 | grep -m1 "can continue"
# debug1: Authentications that can continue: publickey,password
```

To see the other case, remove `support` (`$P user remove support --config $C`), restart the server, and run it again: it shows only `publickey`. Add `support` back afterwards.

### Signing in with a password

```sh
ssh -p 2222 -o PubkeyAuthentication=no -o PreferredAuthentications=password \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    support@127.0.0.1 follow /tmp/pulse/log/app.log
```

Type the password from step 11. The log streams. Terminal 1 shows `support signed in from … with a password`.

### Too many wrong passwords block the address

After 10 wrong passwords, an address can't use passwords for 10 minutes. Keys still work. This loop tries a wrong password 10 times without you typing it (each try takes about a second):

```sh
printf '#!/bin/sh\necho "not the password"\n' > /tmp/pulse/wrong && chmod +x /tmp/pulse/wrong
for i in $(seq 10); do
  SSH_ASKPASS=/tmp/pulse/wrong SSH_ASKPASS_REQUIRE=force \
    ssh -p 2222 -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
        support@127.0.0.1 true </dev/null
done
```

Now:

- Signing in as `support` with the **right** password is refused too. Terminal 1 shows `127.0.0.1 has failed too often and must wait before trying again`.
- Keys still work: `pulse follow /tmp/pulse/log/app.log` streams as usual.
- Restarting the server, or waiting 10 minutes, lets passwords work again.

### A key file that's read at every sign-in

A user with `authorized_keys` can have keys added and removed without restarting the server. Stop the server, then:

```sh
ssh-keygen -q -t ed25519 -N "" -f /tmp/pulse/deploy
$P user add deploy --authorized-keys /tmp/pulse/deploy.keys --config $C
```

It notes that `/tmp/pulse/deploy.keys` doesn't exist yet. Start the server again, and leave it running for all of these:

| Do this | Then `pssh -i /tmp/pulse/deploy deploy@127.0.0.1 follow /tmp/pulse/log/app.log` |
| --- | --- |
| Nothing yet | Refused. Terminal 1: `couldn't read /tmp/pulse/deploy.keys` |
| `cp /tmp/pulse/deploy.pub /tmp/pulse/deploy.keys` | Works, without a restart |
| `chmod 666 /tmp/pulse/deploy.keys` | Refused. Terminal 1: `can be changed by other users, so it isn't used` |
| `chmod 644 /tmp/pulse/deploy.keys` | Works again |
| `echo "from=\"127.0.0.1\" $(cat /tmp/pulse/deploy.pub)" > /tmp/pulse/deploy.keys` | Refused. Terminal 1: `skipped a key with options`. A restricted key is never treated as an unrestricted one |
| `: > /tmp/pulse/deploy.keys` | Refused: the key was removed |

### RSA keys work, but not with SHA-1 signatures

Stop the server, then:

```sh
ssh-keygen -q -t rsa -b 3072 -N "" -f /tmp/pulse/rsa
$P user add old --key-file /tmp/pulse/rsa.pub --config $C
```

Start the server again:

```sh
pssh -i /tmp/pulse/rsa old@127.0.0.1 follow /tmp/pulse/log/app.log                    # works (SHA-2 signatures)
pssh -i /tmp/pulse/rsa -o PubkeyAcceptedAlgorithms=ssh-rsa old@127.0.0.1 true         # refused (SHA-1)
```

## 13. Limits

### Sign in within 60 seconds

Connect without signing in:

```sh
nc 127.0.0.1 2222
```

It prints `SSH-2.0-PulseServer` and waits. After about 60 seconds the server closes the connection and `nc` ends. Terminal 1 shows `127.0.0.1:… said nothing` (with `--verbose`). If you type a line such as `SSH-2.0-test` first, it shows `took too long to sign in` instead.

### Most connections at once

Stop the server, and add a low limit to the top of the settings file:

```sh
printf 'max_connections = 2\n%s\n' "$(cat /tmp/pulse/config.toml)" > /tmp/pulse/config.toml.new && mv /tmp/pulse/config.toml.new /tmp/pulse/config.toml
```

Start the server again. In terminal 2, hold two connections open:

```sh
pulse follow /tmp/pulse/log/app.log </dev/null & first=$!
pulse follow /tmp/pulse/log/app.log </dev/null & second=$!
```

A third one is turned away at once. Terminal 1 shows `turned 127.0.0.1:… away: too many connections`:

```sh
pulse true    # Connection reset by peer
```

Stop the two streams with `kill $first $second`, then remove the `max_connections = 2` line from the settings file and restart the server.

### At most 8 channels in one connection

OpenSSH can run several commands over one connection. Open a shared connection, then start 9 streams over it:

```sh
pssh -i /tmp/pulse/key -M -S /tmp/pulse/ctl -fN me@127.0.0.1
streams=()
for i in $(seq 9); do pssh -S /tmp/pulse/ctl me@127.0.0.1 follow -n 0 /tmp/pulse/log/app.log </dev/null & streams+=($!); done
```

Eight streams start. The ninth is refused with `Session open refused by peer`. ssh then tries a connection of its own for it, without a key, so you also see `Permission denied (publickey)`. Terminal 1 shows `me from … is following` 8 times. Stop them all:

```sh
kill "${streams[@]}" 2>/dev/null; ssh -S /tmp/pulse/ctl -O exit me@127.0.0.1
```

## 14. The host key

The server made its host key on the first start, readable only by you:

```sh
ls -l /tmp/pulse/host_key       # -rw-------
ssh-keygen -lf /tmp/pulse/host_key
```

The fingerprint matches the one in terminal 1's `listening on … with host key SHA256:…` line, and the one ssh sees:

```sh
ssh -v -p 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    nobody@127.0.0.1 2>&1 | grep "Server host key"
```

Restart the server: the fingerprint stays the same, because the key is kept.

If other users can read the key, the server won't start. Stop it, then:

```sh
chmod 644 /tmp/pulse/host_key
./target/debug/pulse-server --config /tmp/pulse/config.toml
# Error: other users can read the host key. Fix it with: chmod 600 /tmp/pulse/host_key
chmod 600 /tmp/pulse/host_key
```

## 15. Server options

These go before any command. Stop the server in terminal 1 first, and set `C="/tmp/pulse/config.toml"` if this terminal doesn't have it.

| Command | What should happen |
| --- | --- |
| `./target/debug/pulse-server --config $C --listen 127.0.0.1:2299` | Listens on port 2299 instead. Connect with `-p 2299` |
| `./target/debug/pulse-server --config $C --path /tmp/pulse/log/nginx` | Shares only that folder, with every user. Terminal 1 lists it for each user, and `psftp` shows only `access.log` |
| `./target/debug/pulse-server check --config $C` | `… is fine` |
| `./target/debug/pulse-server --version` | `pulse-server 0.1.0` |
| `echo 'a long enough password' \| ./target/debug/pulse-server hash-password` | Prints a hash starting with `$argon2id$` |
| `echo short \| ./target/debug/pulse-server hash-password` | Refused: at least 12 characters |

`check` catches mistakes in the settings file:

```sh
printf 'listen = "127.0.0.1:2222"\nbogus = 1\n' > /tmp/pulse/bad.toml
./target/debug/pulse-server check --config /tmp/pulse/bad.toml
# Error: ... unknown field `bogus`, expected one of `listen`, `host_key`, `paths`, `max_connections`, `user`
```

Other mistakes `check` refuses: no `[[user]]` at all, a user with no way to sign in, the same name twice, and a `password_hash` that isn't a real hash.

## 16. Run the automated tests

```sh
cargo test
```

All tests should pass. They start a real server on a random port, so nothing else needs to be running.

| Tests | What they cover |
| --- | --- |
| `tests/server.rs` | Signing in (keys, agent, RSA, passwords, blocking guesses, key files), reading and following over SFTP, staying inside the folders (including a folder swapped for a link mid-request), pipes, read-only, no shell or forwarding, per-user folders, limits, the host key, and streaming with `follow` |
| `tests/cli.rs` | Runs the `pulse-server` program itself: `user add`, `user list`, `user remove`, their mistakes, and every command's help |
| Unit tests in `src/` | Settings checks, password hashing, key parsing, finding the last lines, editing the settings file |

These tests cover streaming:

| Test | What it checks |
| --- | --- |
| `a_log_can_be_streamed_as_it_grows` | New lines, rotation and truncation |
| `streaming_can_carry_on_from_an_offset` | `--offset` and `-n 0` |
| `streaming_keeps_to_the_shared_folders` | Paths outside the folders, symlinks, folders and missing files are refused |
| `follow_explains_itself_and_its_mistakes` | `--help` and wrong options |
| `streaming_goes_on_after_input_ends_and_stops_when_closed` | Keeps streaming after `ssh -n`; frees its place when closed |

To run only some of them:

```sh
cargo test --test cli       # the command-line tests
cargo test stream           # streaming
cargo test follow           # follow's own checks
cargo test password         # anything with "password" in its name
```

## 17. Cleaning up

Stop the server with Ctrl-C in terminal 1, then delete the test folder. It holds the settings, the test keys and the logs, so this removes everything the guide made:

```sh
rm -rf /tmp/pulse
```

## If something goes wrong

| Problem | Fix |
| --- | --- |
| `Address already in use` | Something else is using port 2222. Change `listen` in the config, and `-p 2222` / `-P 2222` in the shortcuts, to another port such as 2299 |
| `Permission denied (publickey)` | Check that the right `-i` key is in the command. The shortcuts set `IdentitiesOnly=yes`, so ssh doesn't try your other keys first and use up the attempts |
| A new user can't sign in | The server reads its users when it starts. Restart it after `user add` |
| `couldn't read the settings` | Run step 1 again; `/tmp` may have been cleared by a restart |
| `other users can read the host key` | Run `chmod 600 /tmp/pulse/host_key` |
| Passwords stopped working | The address was blocked after 10 wrong passwords. Restart the server, or wait 10 minutes |
| `command not found: pulse` | Paste the shortcuts from step 3 into this terminal |
| Nothing appears after writing to the log | Make sure you write to the same path you're following, and that the server is still running in terminal 1 |
