#!/system/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Run the f171 UNNUM-769c chain from a Shell-domain process:
#   uid 2000, groups including uhid (3011) and readtracefs (3012),
#   SELinux Enforcing with no root (e.g. adb shell / Shizuku shell / KrScript
#   shell).  Copies the binary and the kopatch bundle into /data/local/tmp so
#   files stored on /sdcard get executable modes again.
#
# Usage: run_shell.sh [env assignments are passed through the environment]
#   NOLOAD=1          run exploit + escalation + repair/cleanup, skip KernelSU
#   GATE_INIT_ONLY=1  run kopatch + init_module only (safe on a live-root boot)
#   ORACLE_ONLY=1     stop after oracle/rotation (geometry check)
#   UNNUM_BUNDLE=DIR  override bundle directory

SRC="$(cd "$(dirname "$0")/.." 2>/dev/null && pwd)"
if [ -z "$SRC" ] || [ ! -f "$SRC/out/fast769c_f171" ]; then
    echo "run_shell.sh: cannot locate project root from $0" >&2
    exit 2
fi

D=/data/local/tmp/unnumf171
mkdir -p "$D/bundle" 2>/dev/null
cp -f "$SRC/out/fast769c_f171" "$D/fast769c_f171" || exit 3
for f in manager.ko ksud ksuhook.ko kopatch syms.txt syms_min.txt meta; do
    cp -f "$SRC/bundle/$f" "$D/bundle/$f" || exit 3
done
chmod 755 "$D/fast769c_f171" "$D/bundle/kopatch" "$D/bundle/ksud" 2>/dev/null
chmod 644 "$D/bundle/manager.ko" "$D/bundle/ksuhook.ko" \
          "$D/bundle/syms.txt" "$D/bundle/syms_min.txt" "$D/bundle/meta" 2>/dev/null
cd "$D" || exit 3
exec ./fast769c_f171 "$@"
