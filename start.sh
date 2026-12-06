#!/bin/sh
# Start safeAI. The first run installs the app's dependencies; later runs open straight away.
cd "$(dirname "$0")" || exit 1

if ! command -v node >/dev/null 2>&1; then
  echo "safeAI needs Node.js 18 or newer. Install it from https://nodejs.org and run this again."
  exit 1
fi

if [ ! -d node_modules ]; then
  echo "Installing safeAI once. This takes a minute."
  npm install --no-audit --no-fund || { echo "The install failed. Read the messages above."; exit 1; }
fi

exec npm start
