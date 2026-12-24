#!/usr/bin/env bash
# Makes sure an Android device is ready for debugging.
# A USB phone or an already-running emulator is used as-is; otherwise the AVD is started
# and this waits until Android has finished booting. Used as the VS Code pre-launch step.
set -euo pipefail

SDK="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
ADB="$SDK/platform-tools/adb"
AVD="${1:-AlbatrossPhone}"

"$ADB" start-server >/dev/null 2>&1

CONNECTED="$("$ADB" devices | awk 'NR > 1 && $2 == "device" { printf "%s ", $1 }')"
if [[ -n "$CONNECTED" ]]; then
  echo "Android device already connected: $CONNECTED"
  exit 0
fi

echo "No Android device connected. Starting emulator '$AVD'..."
# Detached so the emulator keeps running after this task (and the debug session) ends
nohup "$SDK/emulator/emulator" -avd "$AVD" -no-snapshot-save >/dev/null 2>&1 &

"$ADB" wait-for-device
for _ in $(seq 1 120); do
  if [[ "$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == "1" ]]; then
    echo "Emulator ready."
    exit 0
  fi
  sleep 2
done

echo "Emulator did not finish booting within 4 minutes." >&2
exit 1
