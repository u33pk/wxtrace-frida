#!/bin/bash
# 构建 wxtrace-frida
# 输出：build/agent.so, build/loader, build/test_runner

set -eo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/build"
AGENT_DIR="$SCRIPT_DIR/agent"
CLI_DIR="$SCRIPT_DIR/cli"
LIB_DIR="$SCRIPT_DIR/lib"

NDK_HOME="${NDK_HOME:-/home/orz/Soft/Sdk/ndk/29.0.14206865}"
if [ -n "$ANDROID_NDK_HOME" ]; then
    NDK_HOME="$ANDROID_NDK_HOME"
fi

CC="${CC:-$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang}"
STRIP="${STRIP:-$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip}"

if [ ! -x "$CC" ]; then
    echo "[-] 找不到 NDK clang: $CC" >&2
    echo "    请设置 NDK_HOME 或 ANDROID_NDK_HOME" >&2
    exit 1
fi

mkdir -p "$BUILD_DIR"

echo "[*] 编译 agent.so ..."
"$CC" -DANDROID \
    -fPIC -shared \
    -ffunction-sections -fdata-sections \
    -fvisibility=hidden \
    -I"$AGENT_DIR" -I"$LIB_DIR" \
    "$AGENT_DIR/trace_agent.c" \
    -o "$BUILD_DIR/agent.so" \
    -L"$LIB_DIR" -lfrida-gum \
    -llog -ldl -lm -pthread

echo "[*] 编译 self-test runner ..."
"$CC" -DANDROID \
    -ffunction-sections -fdata-sections \
    -I"$AGENT_DIR" \
    "$AGENT_DIR/test_runner.c" \
    -o "$BUILD_DIR/test_runner" \
    "$BUILD_DIR/agent.so" \
    -llog -ldl -lm -pthread

echo "[*] 编译 ptrace loader ..."
"$CC" -DANDROID \
    -ffunction-sections -fdata-sections \
    -fvisibility=hidden \
    -I"$AGENT_DIR" \
    "$CLI_DIR/loader.c" \
    -o "$BUILD_DIR/loader" \
    -llog -ldl -lm -pthread

echo "[*] strip ..."
"$STRIP" --strip-unneeded "$BUILD_DIR/agent.so" || true
"$STRIP" --strip-unneeded "$BUILD_DIR/test_runner" || true
"$STRIP" --strip-unneeded "$BUILD_DIR/loader" || true

echo "[+] 输出:"
ls -lh "$BUILD_DIR/agent.so" "$BUILD_DIR/test_runner" "$BUILD_DIR/loader"
