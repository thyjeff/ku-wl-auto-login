#!/bin/sh
# Install a standalone Linux or macOS release without root privileges.
set -eu

case "${1-}" in
    '') setup=yes ;;
    --no-setup|--no-start) setup=no ;;
    *) printf '%s\n' 'Usage: installer [--no-setup]' >&2; exit 2 ;;
esac

case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) printf '%s\n' 'This release supports x86-64 and ARM64.' >&2; exit 1 ;;
esac
case "$(uname -s)" in
    Linux) asset="kuwl-linux-$arch"; manifest=SHA256SUMS ;;
    Darwin) asset="kuwl-macos-$arch"; manifest=SHA256SUMS-macos ;;
    *) printf '%s\n' 'This installer is for Linux and macOS.' >&2; exit 1 ;;
esac

bin_dir="$HOME/.local/bin"
destination="$bin_dir/kuwl"
release='https://github.com/thyjeff/ku-wl-auto-login/releases/latest/download'
mkdir -p "$bin_dir"
work=$(mktemp -d "$bin_dir/.kuwl-install.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
curl --disable -fLSs --proto '=https' --proto-redir '=https' --max-time 120 "$release/$asset" -o "$work/$asset"
curl --disable -fLSs --proto '=https' --proto-redir '=https' --max-time 30 "$release/$manifest" -o "$work/checksums"
(
    cd "$work"
    grep -Ex "[a-fA-F0-9]{64}  $asset" checksums > expected
    [ "$(wc -l < expected)" -eq 1 ]
    if [ "$manifest" = SHA256SUMS-macos ]; then
        shasum -a 256 -c expected
    else
        sha256sum --check --strict expected
    fi
)
chmod 755 "$work/$asset"
if [ -d "$destination" ]; then
    printf '%s\n' "Cannot install over a directory: $destination" >&2
    exit 1
fi
mv -f -- "$work/$asset" "$destination"
rm -rf -- "$work"
trap - EXIT HUP INT TERM

printf 'Installed: %s\n' "$destination"
if [ "$setup" = yes ]; then
    config=$("$destination" config --path)
    if [ ! -f "$config" ]; then
        exec "$destination" setup
    fi
fi
