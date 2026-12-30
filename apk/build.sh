#!/usr/bin/env bash
# Build ExprStr f171 APK (Linux; needs Android SDK 36 + JDK 17+).
# Usage: ./build.sh   -> dist/ExprStr-f171-v4.0.apk
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/opt/android-sdk}}"
BT="$SDK/build-tools/36.0.0"
PLATFORM="$SDK/platforms/android-36/android.jar"
[ -d "$SDK" ] || { echo "error: Android SDK not found at $SDK"; exit 1; }
[ -f "$PLATFORM" ] || { echo "error: missing $PLATFORM"; exit 1; }
[ -x "$BT/aapt2" ] || { echo "error: missing $BT/aapt2"; exit 1; }
NDK="${ANDROID_NDK_HOME:-$(ls -d "$SDK"/ndk/* 2>/dev/null | sort -V | tail -1)}"
[ -d "$NDK" ] || { echo "error: Android NDK not found under $SDK/ndk"; exit 1; }
HOST_TAG="linux-x86_64"
CC=""
for api in 31 34 36 29 30; do
  cand="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/aarch64-linux-android${api}-clang"
  if [ -x "$cand" ]; then CC="$cand"; break; fi
done
[ -n "$CC" ] || { echo "error: aarch64 clang not found in $NDK"; exit 1; }
echo "== SDK: $SDK"
echo "== NDK CC: $CC"
WORK="$ROOT/build/work"
rm -rf "$WORK"
mkdir -p "$WORK/classes" "$WORK/slib" "$WORK/dex" "$WORK/apk/lib/arm64-v8a" "$ROOT/dist"
CP="$PLATFORM"
for j in api provider aidl shared annotation; do CP="$CP:$ROOT/libs/$j.jar"; done
# javac our sources
javac -source 8 -target 8 -Xlint:-options -encoding UTF-8 \
    -classpath "$CP" -d "$WORK/classes" $(find "$ROOT/app/src" -name '*.java')
# unpack Shizuku API classes into slib for dexing
for j in api provider aidl shared annotation; do
    (cd "$WORK/slib" && unzip -oq "$ROOT/libs/$j.jar")
done
# dex
"$BT/d8" --release --lib "$PLATFORM" --min-api 31 \
    --output "$WORK/dex" $(find "$WORK/classes" "$WORK/slib" -name '*.class')
# DirtyWrap f171 native driver + rs helper (needs NDK)
mkdir -p "$WORK/dw" "$WORK/dw/ko"
cp "$ROOT"/dw/native/*.c "$ROOT"/dw/native/*.h "$ROOT"/dw/native/*.S "$ROOT"/dw/native/include.inc "$WORK/dw/"
cp "$ROOT"/dw/ko/dfroot-android15-6.6.ko "$WORK/dw/ko/"
"$CC" -O2 -nostdlib -static -ffreestanding -fno-stack-protector -fomit-frame-pointer \
    -Wl,-z,max-page-size=4096 -o "$WORK/dw/splicehelper" "$WORK/dw/splicehelper.c" "$WORK/dw/syscalls.S"
DW_FLAGS="-O2 -fno-stack-protector -fomit-frame-pointer -I$WORK/dw"
( cd "$WORK/dw" && \
  "$CC" $DW_FLAGS -Dmain=exp_dw_main -c exp_dw.c -o exp_dw.o && \
  "$CC" $DW_FLAGS -c main_apk.c -o main_apk.o && \
  "$CC" $DW_FLAGS -c elf_parser.c -o elf_parser.o && \
  "$CC" -c libcxx.S -o libcxx.o && \
  "$CC" $DW_FLAGS -o "$WORK/libdw_f171.so" main_apk.o exp_dw.o elf_parser.o libcxx.o && \
  "$CC" -O2 -o "$WORK/librs.so" rs.c )
cp "$WORK/libdw_f171.so" "$WORK/apk/lib/arm64-v8a/libdw_f171.so"
cp "$WORK/librs.so" "$WORK/apk/lib/arm64-v8a/librs.so"
# resources + manifest
"$BT/aapt2" compile --dir "$ROOT/app/res" -o "$WORK/compiled_res.zip"
"$BT/aapt2" link -o "$WORK/base.apk" \
    --manifest "$ROOT/app/AndroidManifest.xml" \
    -I "$PLATFORM" --min-sdk-version 31 --target-sdk-version 36 \
    --version-code 6 --version-name 4.0 "$WORK/compiled_res.zip"
# assemble
cp "$WORK/base.apk" "$WORK/unsigned.apk"
cp "$WORK/dex/classes.dex" "$WORK/classes.dex"
(cd "$WORK" && zip -q -j unsigned.apk classes.dex)
cp -r "$ROOT/app/assets" "$WORK/apk/assets"
(cd "$WORK/apk" && zip -q -r ../unsigned.apk assets lib)
"$BT/zipalign" -f 4 "$WORK/unsigned.apk" "$WORK/aligned.apk"
# sign
KS="$ROOT/tools/keystore.jks"
if [ ! -f "$KS" ]; then
  keytool -genkeypair -keystore "$KS" -alias dwroot -keyalg RSA -keysize 2048 \
      -validity 10000 -storepass dwroot-f171 -keypass dwroot-f171 \
      -dname "CN=ExprStr f171, O=ExprStr, C=CN"
fi
"$BT/apksigner" sign --ks "$KS" --ks-key-alias dwroot \
    --ks-pass pass:dwroot-f171 --key-pass pass:dwroot-f171 \
    --out "$ROOT/dist/ExprStr-f171-v4.0.apk" "$WORK/aligned.apk"
"$BT/apksigner" verify --verbose "$ROOT/dist/ExprStr-f171-v4.0.apk" | head -8
ls -l "$ROOT/dist/ExprStr-f171-v4.0.apk"
