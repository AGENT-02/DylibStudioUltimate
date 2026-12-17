#!/usr/bin/env bash
# Reproducible macOS Xcode Archive & ESign-ready Unsigned IPA Packaging Script
# Run on macOS after ./scripts/build_ios_deps.sh
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: Building iOS .xcarchive / .ipa requires macOS with Xcode installed." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT="$ROOT/dist"
mkdir -p "$OUT"

xcodebuild \
  -project "$ROOT/ios/DylibStudioUltimate.xcodeproj" \
  -scheme DylibStudioUltimate \
  -configuration Release \
  -sdk iphoneos \
  -arch arm64 \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  -archivePath "$OUT/DylibStudioUltimate.xcarchive" \
  archive

APP_PATH="$OUT/DylibStudioUltimate.xcarchive/Products/Applications/DylibStudioUltimate.app"
PAYLOAD_DIR="$OUT/Payload"
rm -rf "$PAYLOAD_DIR" "$OUT/DylibStudioUltimate-unsigned.ipa"
mkdir -p "$PAYLOAD_DIR"
cp -R "$APP_PATH" "$PAYLOAD_DIR/"
(cd "$OUT" && zip -qry "DylibStudioUltimate-unsigned.ipa" Payload)
rm -rf "$PAYLOAD_DIR"

echo "SUCCESS: Created $OUT/DylibStudioUltimate-unsigned.ipa"
echo "Transfer via AirDrop/Files into ESign and sign with your authorized iOS signing identity & provisioning profile."
