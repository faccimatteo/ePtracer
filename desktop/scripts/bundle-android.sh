#!/bin/sh
# Copies the static Android builds of ePtracer from dist/ into the desktop app,
# which embeds them: run it before `wails build` for a release, on any OS.
#
#   scripts/build-static.sh                               # dist/eptracer-x86_64
#   DOCKER_PLATFORM=linux/arm64 scripts/build-static.sh   # dist/eptracer-aarch64
#   desktop/scripts/bundle-android.sh
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
DIST=${EPTRACER_DIST:-$HERE/../dist}
OUT=$HERE/internal/android/bundled
missing=0
for arch in aarch64 x86_64; do
	if [ -f "$DIST/eptracer-$arch" ]; then
		cp "$DIST/eptracer-$arch" "$OUT/eptracer-$arch"
		echo "bundled eptracer-$arch ($(wc -c <"$OUT/eptracer-$arch") bytes)"
	else
		echo "missing $DIST/eptracer-$arch" >&2
		missing=1
	fi
done
exit $missing
