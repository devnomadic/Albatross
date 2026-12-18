#!/usr/bin/env bash
# Builds a Play-ready, upload-key-signed Android release (.aab for Play, .apk for sideloading).
#
# Keystore: ~/.keystores/albatross-upload.keystore (override with ANDROID_KEYSTORE_PATH).
# Password: macOS Keychain item "albatross-android-keystore" (override with ANDROID_KEYSTORE_PASSWORD).
#
# Usage: Mobile/scripts/publish-android-release.sh [display-version] [version-code]
#   e.g. Mobile/scripts/publish-android-release.sh 1.0 1
set -euo pipefail

cd "$(dirname "$0")/../Albatross.Mobile"

export ANDROID_KEYSTORE_PATH="${ANDROID_KEYSTORE_PATH:-$HOME/.keystores/albatross-upload.keystore}"
export ANDROID_KEY_ALIAS="${ANDROID_KEY_ALIAS:-albatross-upload}"
if [[ ! -f "$ANDROID_KEYSTORE_PATH" ]]; then
  echo "Keystore not found: $ANDROID_KEYSTORE_PATH" >&2
  exit 1
fi
if [[ -z "${ANDROID_KEYSTORE_PASSWORD:-}" ]]; then
  ANDROID_KEYSTORE_PASSWORD="$(security find-generic-password -a albatross-upload -s albatross-android-keystore -w)"
  export ANDROID_KEYSTORE_PASSWORD
fi

if [[ -z "${JAVA_HOME:-}" && -d /opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home ]]; then
  export JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home
fi

args=(-f net10.0-android -c Release)
[[ -n "${1:-}" ]] && args+=("-p:ApplicationDisplayVersion=$1")
[[ -n "${2:-}" ]] && args+=("-p:ApplicationVersion=$2")

dotnet publish "${args[@]}"

echo
echo "Output:"
ls -1 bin/Release/net10.0-android/publish/*-Signed.*
