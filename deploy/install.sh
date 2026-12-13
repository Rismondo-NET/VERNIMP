#!/bin/sh
set -eu
# Compare the archive SHA-256 and unpack into a root-only directory before running this wrapper.
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
release=$(CDPATH='' cd -- "$here/.." && pwd -P)
exec "$release/vernimp-installer" install --release "$release" "$@"
