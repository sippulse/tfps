#!/bin/sh
# https://tfps.co/install.sh — the one-line installer.
#
#     curl -fsSL https://tfps.co/install.sh | sh
#
# This file only fetches the real installer (packaging/install.sh in the repository) and
# runs it as root, so the same script serves the one-liner, a checkout and a release
# tarball. Read that one to see what is installed and where.
set -eu

REPO="sippulse/tfps"

die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || die "curl is required"
get() { curl -fsSL --proto '=https' --proto-redir '=https' "$@"; }

# The installer comes from the same release as the binaries, not from whatever the default
# branch holds today, so pinning a version pins both.
VERSION="${TFPS_VERSION:-latest}"
if [ "$VERSION" = latest ]; then
    url=$(get -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") \
        || die "could not find the latest release"
    VERSION=${url##*/}
fi
case "$VERSION" in
    ''|latest|releases|*[!A-Za-z0-9._-]*) die "unexpected release name: $VERSION" ;;
esac
SCRIPT="https://raw.githubusercontent.com/$REPO/$VERSION/packaging/install.sh"

# A relative tarball path means the directory the administrator is in now.
case "${TFPS_TARBALL:-}" in
    ''|/*|*://*) ;;
    *) TFPS_TARBALL="$(pwd)/$TFPS_TARBALL" ;;
esac

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM
get -o "$TMP/install.sh" "$SCRIPT" || die "could not download $SCRIPT"
# Installers up to v0.3.1 trust the current directory when it looks like the repository.
# Run from an empty one of our own, there is nothing to trust.
cd "$TMP"

# The knobs pass through sudo explicitly, because sudo resets the environment by default.
set -- env TFPS_VERSION="$VERSION" \
    ${TFPS_TARBALL:+TFPS_TARBALL="$TFPS_TARBALL"} \
    ${TFPS_SHA256:+TFPS_SHA256="$TFPS_SHA256"} \
    ${TFPS_FROM_SOURCE:+TFPS_FROM_SOURCE="$TFPS_FROM_SOURCE"} \
    ${TFPS_FORCE_BUILD:+TFPS_FORCE_BUILD="$TFPS_FORCE_BUILD"} \
    sh "$TMP/install.sh"
if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null 2>&1 || die "not root and sudo is not available; run as root"
    set -- sudo "$@"
fi
"$@"
