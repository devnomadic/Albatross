#!/usr/bin/env bash
# Makes sure an Android device is ready for debugging. Used as the VS Code pre-launch step.
#
#   ensure-android-device.sh [--fresh] [AVD]
#
# Default: a USB phone or an already-running emulator is used as-is; otherwise the AVD is started
# and this waits until Android has finished booting.
#
# --fresh: if the AVD's emulator is running, it's closed first, and the AVD is always cold-booted
# (no Quick Boot snapshot is loaded or saved), so each debug session starts from a clean boot with
# fresh network and DNS settings. Apps and their data on the emulator are kept. A USB phone, if one
# is connected, is still used as-is and no emulator is started.
set -euo pipefail

SDK="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
ADB="$SDK/platform-tools/adb"

FRESH=0
if [[ "${1:-}" == "--fresh" ]]; then
  FRESH=1
  shift
fi
AVD="${1:-AlbatrossPhone}"

"$ADB" start-server >/dev/null 2>&1

# Serials of booted devices ("device" state), and the running emulators that belong to $AVD
connected() { "$ADB" devices | awk 'NR > 1 && $2 == "device" { print $1 }'; }
avd_emulators() {
  local serial
  for serial in $(connected); do
    [[ "$serial" == emulator-* ]] || continue
    if [[ "$("$ADB" -s "$serial" emu avd name 2>/dev/null | head -1 | tr -d '\r')" == "$AVD" ]]; then
      echo "$serial"
    fi
  done
}

if [[ "$FRESH" == 1 ]]; then
  for serial in $(avd_emulators); do
    echo "Closing $serial ($AVD) for a clean start..."
    "$ADB" -s "$serial" emu kill >/dev/null 2>&1 || true
    for _ in $(seq 1 30); do
      connected | grep -qx "$serial" || break
      sleep 1
    done
  done

  PHONES="$(connected | grep -v '^emulator-' | tr '\n' ' ' || true)"
  if [[ -n "$PHONES" ]]; then
    echo "USB phone connected, using it: $PHONES"
    exit 0
  fi
else
  CONNECTED="$(connected | tr '\n' ' ')"
  if [[ -n "$CONNECTED" ]]; then
    echo "Android device already connected: $CONNECTED"
    exit 0
  fi
fi

# Starts the emulator in its own session, with no controlling terminal. VS Code closes a task's terminal when
# the task ends, and QEMU quits on the resulting SIGHUP (it installs its own handler, so nohup isn't enough).
# Output goes to a log in the temp folder.
LOG="${TMPDIR:-/tmp}/albatross-emulator-$AVD.log"
start_detached() {
  perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV or die "exec failed: $!"' -- "$@" </dev/null >"$LOG" 2>&1 &
}

if [[ "$FRESH" == 1 ]]; then
  echo "Cold-booting emulator '$AVD'..."
  start_detached "$SDK/emulator/emulator" -avd "$AVD" -no-snapshot-load -no-snapshot-save
else
  echo "No Android device connected. Starting emulator '$AVD'..."
  start_detached "$SDK/emulator/emulator" -avd "$AVD" -no-snapshot-save
fi

# Wait for this AVD's emulator (other emulators may be running too) to finish booting
for _ in $(seq 1 150); do
  for serial in $(avd_emulators); do
    if [[ "$("$ADB" -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == "1" ]]; then
      echo "Emulator ready: $serial"
      exit 0
    fi
  done
  sleep 2
done

echo "Emulator did not finish booting within 5 minutes. Its log: $LOG" >&2
exit 1
