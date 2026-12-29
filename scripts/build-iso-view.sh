#!/usr/bin/env bash
# Requires the locally built, static official wimlib 1.14.5 sources.
set -euo pipefail
cd "$(dirname "$0")"/..
test "$#" = 1 || { echo "usage: $0 PATH_TO_WIMLIB_1.14.5" >&2; exit 1; }
wim="$(realpath "$1")"
grep -q '^#define WIMLIB_MAJOR_VERSION 1$' "$wim/include/wimlib.h"
grep -q '^#define WIMLIB_MINOR_VERSION 14$' "$wim/include/wimlib.h"
grep -q '^#define WIMLIB_PATCH_VERSION 5$' "$wim/include/wimlib.h"
mkdir -p target
cc -std=c11 -O2 -Wall -Wextra -Werror -I"$wim/include" scripts/iso-wim-view.c \
    "$wim/.libs/libwim.a" -pthread \
    -Wl,--wrap=full_read,--wrap=full_pread,--wrap=filedes_seek,--wrap=fstat64 \
    -o target/iso-wim-view
