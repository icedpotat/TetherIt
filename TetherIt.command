#!/bin/sh
# Double-click in Finder to start tethering. Close the window / Ctrl+C to stop.
DIR="$(cd "$(dirname "$0")" && pwd)"
[ -x "$DIR/tetherit" ] || sh "$DIR/build.sh"
exec sudo "$DIR/tetherit"
