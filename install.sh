#!/bin/sh
# Install Bloatrail on macOS or Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/Juuzoe/bloatrail/main/install.sh | sh
#
# Downloads the release archive for this machine, checks it against the
# published checksum and, for releases after 0.5.0, against the signed build
# provenance using the GitHub CLI, then copies the binaries into place.
#
#   BLOATRAIL_VERSION       install a specific tag instead of the latest
#   BLOATRAIL_INSTALL_DIR   install somewhere other than the default
#   BLOATRAIL_NO_VERIFY=1   proceed even if the checksum or, for releases after
#                           0.5.0, the build provenance cannot be checked

set -eu

REPO="Juuzoe/bloatrail"
BIN="bloatrail"

info() { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

need() {
    command -v "$1" >/dev/null 2>&1 || die "this script needs $1, which is not installed"
}

# --- what are we running on? -------------------------------------------------

detect_target() {
    os=$(uname -s)
    arch=$(uname -m)

    case "$arch" in
        x86_64 | amd64) arch=x86_64 ;;
        arm64 | aarch64) arch=aarch64 ;;
        *) die "unsupported processor: $arch. Build from source with: cargo install --git https://github.com/$REPO" ;;
    esac

    case "$os" in
        Darwin)
            echo "${arch}-apple-darwin"
            ;;
        Linux)
            # The musl build is static and runs anywhere, glibc or not, so it
            # is the default on both architectures.
            echo "${arch}-unknown-linux-musl"
            ;;
        *)
            die "unsupported system: $os. Build from source with: cargo install --git https://github.com/$REPO"
            ;;
    esac
}

# Releases before 0.4.0 published no static ARM build, so asking one of them
# for it falls back to the glibc build rather than failing.
fallback_target() {
    case "$1" in
        aarch64-unknown-linux-musl) echo "aarch64-unknown-linux-gnu" ;;
    esac
}

# --- where does it go? -------------------------------------------------------

detect_install_dir() {
    if [ -n "${BLOATRAIL_INSTALL_DIR:-}" ]; then
        echo "$BLOATRAIL_INSTALL_DIR"
    elif [ -w /usr/local/bin ]; then
        echo /usr/local/bin
    elif [ -n "${HOME:-}" ]; then
        echo "$HOME/.local/bin"
    else
        die "HOME is not set and /usr/local/bin is not writable. Set BLOATRAIL_INSTALL_DIR to choose a location."
    fi
}

# Name the file the user's shell actually reads. Getting this wrong is worse
# than saying nothing: macOS has defaulted to zsh since Catalina, and zsh never
# reads ~/.profile.
shell_profile() {
    case "$(basename "${SHELL:-sh}")" in
        zsh) echo "${ZDOTDIR:-$HOME}/.zshrc" ;;
        bash)
            if [ "$(uname -s)" = "Darwin" ]; then
                echo "$HOME/.bash_profile"
            else
                echo "$HOME/.bashrc"
            fi
            ;;
        fish) echo "${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish" ;;
        *) echo "$HOME/.profile" ;;
    esac
}

# --- fetch -------------------------------------------------------------------

# The releases/latest page redirects to the newest tag, so following the
# redirect names the version without the REST API. The API allows 60
# unauthenticated requests an hour per address and answers 403 once a shared
# address (an office NAT, a pool of CI runners) has spent them, so it is only
# the fallback.
latest_version() {
    tag=$(curl -fsSIL -o /dev/null -w '%{url_effective}' \
        "https://github.com/$REPO/releases/latest" 2>/dev/null |
        sed -n 's#^.*/releases/tag/\([^/?]*\).*$#\1#p')
    if [ -n "$tag" ]; then
        echo "$tag"
        return
    fi
    curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" |
        sed -n 's/.*"tag_name" *: *"\([^"]*\)".*/\1/p' |
        head -n 1
}

checksum_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo ""
    fi
}

# Refuse to install something that could not be checked, unless the caller has
# said otherwise. Skipping quietly would make a tampered download and a normal
# one look identical.
verify() {
    archive_path="$1"
    archive_name="$2"
    sums="$3"

    if [ ! -s "$sums" ]; then
        unverified "the checksum file could not be downloaded"
        return
    fi

    # Tolerate a trailing carriage return in case a line was produced on Windows.
    expected=$(sed 's/\r$//' "$sums" | grep " $archive_name\$" | awk '{print $1}' | head -n 1)
    if [ -z "$expected" ]; then
        unverified "SHA256SUMS lists no entry for $archive_name"
        return
    fi

    actual=$(checksum_of "$archive_path")
    if [ -z "$actual" ]; then
        unverified "neither sha256sum nor shasum is installed"
        return
    fi

    if [ "$actual" != "$expected" ]; then
        die "checksum mismatch for $archive_name
  expected $expected
  got      $actual
The download does not match what the release publishes. Nothing was installed."
    fi
    info "Checksum verified"
}

# True for every release after 0.5.0, the first ones to carry a signed
# provenance bundle. A tag that cannot be read as MAJOR.MINOR.PATCH is treated
# as new, so an odd name never relaxes the check.
publishes_provenance() {
    v=${1#v}
    v=${v%%[-+]*}
    case "$v" in
        *.*.*) ;;
        *) return 0 ;;
    esac
    major=${v%%.*}
    rest=${v#*.}
    minor=${rest%%.*}
    patch=${rest#*.}
    case "$major$minor$patch" in
        "" | *[!0-9]*) return 0 ;;
    esac
    [ "$major" -gt 0 ] || [ "$minor" -gt 5 ] || { [ "$minor" -eq 5 ] && [ "$patch" -gt 0 ]; }
}

# The checksum file comes from the same release as the archive, so it catches
# corruption but not a deliberate swap of both. The provenance bundle is signed
# by the release workflow itself, and the GitHub CLI checks that signature.
verify_provenance() {
    archive_path="$1"
    archive_name="$2"
    bundle="$3"
    release="$4"

    # Releases up to 0.5.0 were published before provenance was signed, so for
    # them alone the checksum is all there is.
    if ! publishes_provenance "$release"; then
        warn "build provenance not checked: $release predates signed provenance
  (releases up to 0.5.0 have none). Relying on the checksum alone."
        return
    fi

    # From then on a missing check is treated like a missing checksum: anyone
    # able to replace the archive could also delete the bundle.
    if ! command -v gh >/dev/null 2>&1 ||
        ! gh attestation verify --help >/dev/null 2>&1; then
        unverified "checking the signed build provenance needs the GitHub CLI
(gh 2.49 or newer), which is not installed. Install it from https://cli.github.com
and re-run"
        return
    fi

    if [ ! -s "$bundle" ]; then
        unverified "the provenance bundle (provenance.sigstore.jsonl) is missing from
the release or could not be downloaded"
        return
    fi

    if ! gh attestation verify "$archive_path" \
        --repo "$REPO" \
        --bundle "$bundle" \
        --signer-workflow "$REPO/.github/workflows/release.yml" >/dev/null; then
        die "build provenance verification failed for $archive_name
gh could not confirm that the archive was built by the $REPO release
workflow; its output above says why. Nothing was installed."
    fi
    info "Build provenance verified"
}

unverified() {
    if [ "${BLOATRAIL_NO_VERIFY:-0}" = "1" ]; then
        warn "installing without verifying the download: $1"
        return
    fi
    die "cannot verify the download: $1
Re-run with BLOATRAIL_NO_VERIFY=1 to install anyway, or download the archive
and check it by hand: https://github.com/$REPO/releases"
}

main() {
    need curl
    need tar

    target=$(detect_target)

    version=${BLOATRAIL_VERSION:-}
    if [ -z "$version" ]; then
        version=$(latest_version) || true
        [ -n "$version" ] || die "could not determine the latest version; set BLOATRAIL_VERSION to install a specific one"
    fi

    archive="$BIN-$version-$target.tar.gz"
    url="https://github.com/$REPO/releases/download/$version/$archive"

    tmp=$(mktemp -d)
    # Each signal exits explicitly. A handler that only cleans up would return
    # to the interrupted line and carry on against a directory it just deleted,
    # reporting the interruption as a corrupt archive.
    trap 'rm -rf "$tmp"' EXIT
    trap 'rm -rf "$tmp"; exit 130' INT
    trap 'rm -rf "$tmp"; exit 143' TERM

    info "Downloading $BIN $version for $target"
    if ! curl -fsSL "$url" -o "$tmp/$archive" 2>/dev/null; then
        fallback=$(fallback_target "$target")
        [ -n "$fallback" ] || die "could not download $url
Check https://github.com/$REPO/releases for the available builds."
        info "$version has no $target build; trying $fallback"
        target=$fallback
        archive="$BIN-$version-$target.tar.gz"
        url="https://github.com/$REPO/releases/download/$version/$archive"
        curl -fsSL "$url" -o "$tmp/$archive" ||
            die "could not download $url
Check https://github.com/$REPO/releases for the available builds."
    fi

    curl -fsSL "https://github.com/$REPO/releases/download/$version/SHA256SUMS" \
        -o "$tmp/SHA256SUMS" 2>/dev/null || true
    verify "$tmp/$archive" "$archive" "$tmp/SHA256SUMS"

    if command -v gh >/dev/null 2>&1; then
        curl -fsSL "https://github.com/$REPO/releases/download/$version/provenance.sigstore.jsonl" \
            -o "$tmp/provenance.sigstore.jsonl" 2>/dev/null || true
    fi
    verify_provenance "$tmp/$archive" "$archive" "$tmp/provenance.sigstore.jsonl" "$version"

    tar xzf "$tmp/$archive" -C "$tmp"
    payload="$tmp/$BIN-$version-$target"
    [ -f "$payload/$BIN" ] || die "the archive did not contain $BIN"

    dir=$(detect_install_dir)

    # Create and write through one code path, so a directory that needs root is
    # handled rather than aborting on mkdir before the fallback is reached.
    if [ -d "$dir" ] && [ -w "$dir" ]; then
        elevate=""
    elif mkdir -p "$dir" 2>/dev/null && [ -w "$dir" ]; then
        elevate=""
    elif command -v sudo >/dev/null 2>&1; then
        info "$dir needs elevated permissions"
        elevate="sudo"
        $elevate mkdir -p "$dir"
    else
        die "$dir cannot be written to and sudo is unavailable. Set BLOATRAIL_INSTALL_DIR to somewhere you can write."
    fi

    installed=""
    # The desktop app ships in the macOS archives; on Linux it is built from
    # source, so it is installed only when the archive actually carries it.
    for name in "$BIN" "$BIN-gui"; do
        if [ -f "$payload/$name" ]; then
            $elevate install -m 755 "$payload/$name" "$dir/$name"
            installed="$installed $name"
        fi
    done

    info "Installed$installed to $dir"

    case ":${PATH:-}:" in
        *":$dir:"*) ;;
        *)
            profile=$(shell_profile)
            info ""
            info "$dir is not on your PATH. Add it with:"
            info "  echo 'export PATH=\"$dir:\$PATH\"' >> $profile"
            info "Then open a new terminal, or run it by full path:"
            info "  $dir/$BIN scan"
            info ""
            return
            ;;
    esac

    info ""
    info "Try it:  $BIN scan"
}

main "$@"
