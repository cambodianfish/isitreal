#!/bin/bash
# Copies the shared checker files into extension/ and makes a zip for the Chrome Web Store.
set -e
cd "$(dirname "$0")"
cp analyzer.js i18n.js app.js extension/
mkdir -p extension/lang && cp lang/*.js extension/lang/
cp index.html extension/checker.html
rm -f is-it-real-extension.zip
(cd extension && zip -qr ../is-it-real-extension.zip . -x '*.DS_Store')
echo "extension/ updated; is-it-real-extension.zip ready"
