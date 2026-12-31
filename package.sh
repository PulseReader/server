set -eu

cd "$(dirname "$0")"
dist=$PWD/dist
built=$(cargo metadata --no-deps --format-version 1 | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$dist"
program=$stage/pulse-server
export CARGO_PROFILE_RELEASE_STRIP=true CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1

case "$(uname -s)" in
Darwin)
  label=macos
  for target in aarch64-apple-darwin x86_64-apple-darwin; do
    rustup target add "$target"
    cargo build --release --target "$target"
  done
  lipo -create -output "$program" \
    "$built/aarch64-apple-darwin/release/pulse-server" \
    "$built/x86_64-apple-darwin/release/pulse-server"
  if [ -n "${SIGN_IDENTITY:-}" ]; then
    codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$program"
  else
    codesign --force --sign - "$program"
  fi
  ;;
Linux)
  case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) arch=$(uname -m) ;;
  esac
  label=linux-$arch
  if command -v cargo-zigbuild >/dev/null 2>&1; then
    cargo zigbuild --release --target "$arch-unknown-linux-gnu.2.17"
    cp "$built/$arch-unknown-linux-gnu/release/pulse-server" "$program"
  else
    echo "cargo-zigbuild isn't installed, so this build needs Linux as new as this machine's or newer." >&2
    cargo build --release
    cp "$built/release/pulse-server" "$program"
  fi
  ;;
*)
  echo "pulse-server builds on macOS and Linux." >&2
  exit 1
  ;;
esac

chmod 755 "$program"
cp deploy/pulse-server.service "$stage/"
archive=pulse-server-$label.tar.gz
tar -czf "$dist/$archive" -C "$stage" pulse-server pulse-server.service
cd "$dist"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$archive" >"$archive.sha256"
else
  shasum -a 256 "$archive" >"$archive.sha256"
fi
ls -lh "$dist"
