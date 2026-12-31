set -eu

say() {
  printf '%s\n' "$1"
}

stop() {
  printf '%s\n' "$1" >&2
  exit 1
}

checksum() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1"
  else
    shasum -a 256 "$1"
  fi | cut -d ' ' -f 1
}

allow_indexing() {
  extra=$unit.d
  grep -qsx 'SystemCallFilter=@system-service' "$unit" || return 0
  grep -qsx 'SystemCallFilter=~@privileged @resources' "$unit" || return 0
  if grep -qs '^SystemCallFilter=[^~]*setpriority' "$unit" "$extra"/*.conf; then
    return 0
  fi
  mkdir -p "$extra"
  printf '[Service]\nSystemCallFilter=setpriority\n' >"$extra/indexing.conf"
  chmod 644 "$extra/indexing.conf"
  systemctl daemon-reload
  changed=yes
  say "Changed the service, so that indexing a large log no longer stops the server."
}

set_up_service() {
  unit=/etc/systemd/system/pulse-server.service
  if [ ! -e "$unit" ]; then
    id pulse-server >/dev/null 2>&1 || useradd --system --user-group --shell /usr/sbin/nologin pulse-server
    mkdir -p /etc/pulse-server
    cp "$work/pulse-server.service" "$unit"
    chmod 644 "$unit"
    systemctl daemon-reload
    say "Set up the pulse-server service."
  fi
  allow_indexing
  if systemctl is-active --quiet pulse-server; then
    if [ -n "$changed" ]; then
      systemctl restart pulse-server
      say "Restarted the service."
    fi
  elif grep -qs '^\[\[user\]\]' /etc/pulse-server/config.toml; then
    say "The service isn't running. Start it with: sudo systemctl enable --now pulse-server"
  else
    say "Next, add a user with their public key, then start the service:"
    say "  sudo pulse-server user add alice --key-file alice.pub"
    say "  sudo systemctl enable --now pulse-server"
  fi
}

install_server() {
  repository=PulseReader/server
  case "$(uname -s)" in
  Linux)
    case "$(uname -m)" in
    x86_64 | amd64) label=linux-x86_64 ;;
    aarch64 | arm64) label=linux-aarch64 ;;
    *) stop "There's no download for $(uname -m) processors. Build it from source: https://github.com/$repository" ;;
    esac
    ;;
  Darwin) label=macos ;;
  *) stop "pulse-server runs on Linux and macOS." ;;
  esac
  command -v curl >/dev/null 2>&1 || stop "This needs curl."

  if [ -n "${VERSION:-}" ]; then
    from=https://github.com/$repository/releases/download/v${VERSION#v}
  else
    from=https://github.com/$repository/releases/latest/download
  fi

  admin=
  [ "$(id -u)" != 0 ] || admin=yes
  if [ -n "${BIN_DIR:-}" ]; then
    bin=$BIN_DIR
  elif [ -n "$admin" ]; then
    bin=/usr/local/bin
  else
    [ ! -e /usr/local/bin/pulse-server ] || stop "pulse-server is installed in /usr/local/bin. Run this with sudo to update it."
    bin=$HOME/.local/bin
  fi

  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  archive=pulse-server-$label.tar.gz
  curl --proto '=https' --tlsv1.2 -fsSL "$from/$archive" -o "$work/$archive" || stop "Couldn't download $from/$archive"
  curl --proto '=https' --tlsv1.2 -fsSL "$from/$archive.sha256" -o "$work/$archive.sha256" || stop "Couldn't download the checksum of $archive."
  [ "$(checksum "$work/$archive")" = "$(cut -d ' ' -f 1 "$work/$archive.sha256")" ] || stop "The download is damaged. Run this again."
  tar -xzf "$work/$archive" -C "$work"

  mkdir -p "$bin"
  cp "$work/pulse-server" "$bin/.pulse-server.new"
  chmod 755 "$bin/.pulse-server.new"
  new=$("$bin/.pulse-server.new" --version) || {
    rm -f "$bin/.pulse-server.new"
    stop "The downloaded program doesn't run on this machine."
  }
  old=
  [ ! -x "$bin/pulse-server" ] || old=$("$bin/pulse-server" --version 2>/dev/null || true)
  changed=yes
  if cmp -s "$bin/.pulse-server.new" "$bin/pulse-server"; then
    changed=
    rm -f "$bin/.pulse-server.new"
    say "pulse-server ${new##* } is already installed in $bin."
  else
    mv -f "$bin/.pulse-server.new" "$bin/pulse-server"
    if [ -n "$old" ]; then
      say "Updated pulse-server from ${old##* } to ${new##* } in $bin."
    else
      say "Installed pulse-server ${new##* } in $bin."
    fi
  fi

  if [ -n "$admin" ] && [ "$bin" = /usr/local/bin ] && [ -d /run/systemd/system ]; then
    set_up_service
  elif [ -z "$old" ]; then
    say "Make a settings file as shown at https://github.com/$repository#try-it-on-your-computer"
    say "Then run: $bin/pulse-server --config config.toml"
    case :$PATH: in
    *:"$bin":*) ;;
    *) say "$bin isn't on your PATH yet." ;;
    esac
  fi
}

install_server
