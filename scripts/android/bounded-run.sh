#!/bin/sh
# One instrumented run on one emulator, bounded and cleaned up after.
#
#   bounded-run.sh SECONDS NAME CLASSES [am instrument arguments...]
#
# CLASSES is a comma-separated list of test classes, by simple name (found
# under the app's androidTest sources) or fully qualified; a method may follow
# a class as `Class#method`. Any further arguments go to `am instrument`
# unchanged (`-e shots light`, `-e locale ar-XB`, ...). The APKs must already
# be installed.
#
# Environment:
#   ANDROID_SERIAL  the device, when more than one is attached
#   LOG_DIR         where the run's log and logcat go (default build/android-runs)
#   DENSITY         `wm density` for the run (Display size), reset after
#   SHOTS_OUT       empty the app's `shots/` before the run and pull it here
#                   after
#
# The run:
# - is ended by a hard alarm after SECONDS (perl's `alarm`; there is no
#   `timeout` on macOS). Without perl it refuses to run;
# - runs with ANDROID_BRIDGE_LAN empty, so nothing it starts joins the LAN;
# - takes root first where the image allows it, so a thread dump never
#   restarts adbd in the middle of a run;
# - streams logcat to LOG_DIR for its whole length;
# - on exit, however it ends, puts back font scale, the app's languages,
#   display size and density, animation scales, high-contrast text and bold
#   text, so a stopped run never leaves the emulator at 200% or in ar-XB;
# - when the alarm fires, dumps the app's threads (`debuggerd -j`, with root),
#   force-stops the app and kills the instrumentation on the device, then exits
#   with status 124;
# - otherwise exits 0 only when the runner ran at least one test, reported
#   `OK (...)`, and nothing failed, crashed or was cut short, and 1 when it
#   did not: `am instrument` itself exits 0 whatever the tests did.
set -u

[ $# -ge 3 ] || { echo "usage: $0 SECONDS NAME CLASSES [am instrument arguments...]" >&2; exit 2; }
seconds="$1"
name="$2"
classes="$3"
shift 3

perl -e 'alarm 1; alarm 0' 2>/dev/null || { echo "bounded-run: perl's alarm is unavailable; refusing an unbounded run" >&2; exit 2; }
: "${ANDROID_HOME:?set ANDROID_HOME to the Android SDK}"
export ANDROID_BRIDGE_LAN=

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
sources="$root/apps/android/app/src/androidTest"
package=com.voria.umsh
runner="$package.test/$package.app.UmshTestRunner"
adb="$ANDROID_HOME/platform-tools/adb"
[ -n "${ANDROID_SERIAL:-}" ] && adb="$adb -s $ANDROID_SERIAL"
log_dir="${LOG_DIR:-$root/build/android-runs}"
mkdir -p "$log_dir"
log="$log_dir/$name.log"

# Simple names become fully qualified ones.
list=
for entry in $(echo "$classes" | tr ',' ' '); do
    class="${entry%%#*}"
    method=
    [ "$class" != "$entry" ] && method="#${entry#*#}"
    case "$class" in
        *.*) qualified="$class" ;;
        *)
            file="$(find "$sources" -name "$class.kt" | head -1)"
            [ -n "$file" ] || { echo "bounded-run: no test class $class under $sources" >&2; exit 2; }
            qualified="$(sed -n 's/^package //p' "$file" | head -1).$class"
            ;;
    esac
    list="$list${list:+,}$qualified$method"
done

# Root before the run, where the image allows it; a Play image refuses.
rooted=no
if $adb root >/dev/null 2>&1; then
    $adb wait-for-device
    [ "$($adb shell id -u 2>/dev/null | tr -d '\r')" = 0 ] && rooted=yes
fi

reset_device() {
    $adb shell settings put system font_scale 1.0
    $adb shell cmd locale set-app-locales "$package" --locales "''" >/dev/null 2>&1
    $adb shell wm size reset
    $adb shell wm density reset
    $adb shell settings put global window_animation_scale 1
    $adb shell settings put global transition_animation_scale 1
    $adb shell settings put global animator_duration_scale 1
    $adb shell settings put secure high_text_contrast_enabled 0
    $adb shell settings put secure font_weight_adjustment 0
}

logcat=
finish() {
    [ -n "$logcat" ] && kill "$logcat" 2>/dev/null
    reset_device
    echo "end $(date +%H:%M:%S)" >> "$log"
}
trap finish EXIT
trap 'exit 130' INT TERM

[ -n "${DENSITY:-}" ] && $adb shell wm density "$DENSITY"
[ -n "${SHOTS_OUT:-}" ] && $adb shell rm -rf "/sdcard/Android/data/$package/files/shots"

$adb logcat -c
$adb logcat -v threadtime > "$log_dir/$name-logcat.txt" 2>&1 &
logcat=$!

echo "start $(date +%H:%M:%S) root=$rooted alarm=${seconds}s $list $*" > "$log"
perl -e 'alarm shift; exec @ARGV' "$seconds" \
    $adb shell am instrument -w -r -e class "$list" "$@" "$runner" >> "$log" 2>&1
status=$?

if [ $status -eq 142 ]; then
    # SIGALRM: the host side is gone, the device side is not.
    echo "alarm after ${seconds}s" >> "$log"
    pid="$($adb shell pidof "$package" 2>/dev/null | tr -d '\r')"
    if [ -n "$pid" ] && [ $rooted = yes ]; then
        $adb shell debuggerd -j "$pid" > "$log_dir/$name-threads.txt" 2>&1
        echo "threads: $log_dir/$name-threads.txt" >> "$log"
    fi
    $adb shell am force-stop "$package"
    $adb shell pkill -f com.android.commands.am >/dev/null 2>&1
    status=124
elif [ $status -eq 0 ]; then
    if ! grep -q '^OK (' "$log" || grep -q '^OK (0 tests)' "$log" ||
        grep -qE '^FAILURES!!!|INSTRUMENTATION_FAILED|shortMsg=Process crashed|INSTRUMENTATION_STATUS_CODE: -2' "$log"; then
        echo "failed: the runner did not report every test passing" >> "$log"
        status=1
    fi
fi

if [ -n "${SHOTS_OUT:-}" ]; then
    mkdir -p "$SHOTS_OUT"
    $adb pull "/sdcard/Android/data/$package/files/shots/." "$SHOTS_OUT" >/dev/null 2>&1
fi

grep -E "^OK|^FAILURES|^Tests run|INSTRUMENTATION_CODE|alarm after|^failed:" "$log"
echo "log: $log"
exit $status
