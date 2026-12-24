#!/bin/sh
# Rebuilds the bundled ML-DSA-65 (VoterKey's engine below iOS/macOS 26).
set -eu
cd "$(dirname "$0")"
npm ci --no-audit --no-fund >/dev/null 2>&1 || npm install --no-audit --no-fund >/dev/null
out=../../Sources/ShywareSDK/Resources/mldsa/noble-mldsa65.js
npx esbuild entry.mjs --bundle --format=iife --target=es2020 --minify --legal-comments=eof --outfile="$out"
echo "$(shasum -a 256 "$out")"
