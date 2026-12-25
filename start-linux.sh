#!/bin/sh
cd -- "$(dirname -- "$0")" || exit 1
if [ -x ./node/bin/node ]; then exec ./node/bin/node src/server/server.js "$@"; fi
exec node src/server/server.js "$@"
