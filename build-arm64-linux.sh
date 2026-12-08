#!/bin/sh
# Build an aarch64-linux-gnu executable that embeds the Janet runtime and
# microsocks.janet, so no Janet installation is needed on the target.
# This is a release build: -Oz, section GC, stripped symbols, and unused
# Janet features disabled. The result is dynamically linked against glibc.
#
# Requirements:
#   - Zig (zig cc) for cross compilation
#   - A Janet checkout that has been built (build/c/janet.c)
#     Set JANET_SRC if it is not at ../janet.
#
# Usage:
#   ./build-arm64-linux.sh              # builds ./microsocks-arm64-linux
#   OUT=/path/to/bin ./build-arm64-linux.sh
set -eu

JANET_SRC=${JANET_SRC:-../janet}
OUT=${OUT:-microsocks-arm64-linux}
TARGET=${TARGET:-aarch64-linux-gnu}
LIBS=${LIBS:--lm -lpthread -ldl -lrt}

JANET_C="$JANET_SRC/build/c/janet.c"
JANET_H="$JANET_SRC/src/include/janet.h"
JANET_CONF="$JANET_SRC/src/conf/janetconf.h"
if [ ! -f "$JANET_C" ] || [ ! -f "$JANET_H" ] || [ ! -f "$JANET_CONF" ]; then
    echo "error: $JANET_SRC has not been built (missing build/c/janet.c or janet headers)" >&2
    echo "       run 'make' in the Janet checkout, or set JANET_SRC" >&2
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/microsocks-arm64.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/inc"
cp "$JANET_C" "$WORK/"
cp "$JANET_H" "$JANET_CONF" "$WORK/inc/"

# Turn the Janet script into a C byte array to embed in the executable.
python3 - microsocks.janet "$WORK/source.h" <<'PY'
import sys

source, output = sys.argv[1], sys.argv[2]
data = open(source, 'rb').read()
with open(output, 'w') as f:
    f.write('static const unsigned char microsocks_source[] = {\n')
    for i in range(0, len(data), 12):
        f.write('  ' + ','.join('0x%02x' % b for b in data[i:i + 12]) + ',\n')
    f.write('};\n')
    f.write('static const int microsocks_source_len = %d;\n' % len(data))
PY

cat > "$WORK/main.c" <<'EOF'
#include <janet.h>
#include "source.h"

int main(int argc, char **argv) {
    janet_init();
    JanetTable *env = janet_core_env(NULL);

    /* Make (dyn :args) look exactly like it does under the janet CLI. */
    JanetArray *args = janet_array(argc);
    for (int i = 0; i < argc; i++) {
        janet_array_push(args, janet_cstringv(argv[i]));
    }
    janet_table_put(env, janet_ckeywordv("args"), janet_wrap_array(args));

    /* The script ends in (ev/sleep ...), so run the event loop afterwards. */
    Janet out;
    if (janet_dobytes(env, microsocks_source, microsocks_source_len,
                      "microsocks.janet", &out)) {
        janet_deinit();
        return 1;
    }
    janet_loop();
    janet_deinit();
    return 0;
}
EOF

# Unused Janet subsystems; the proxy only needs the core, event loop and net.
FEATURES='-DJANET_NO_DYNAMIC_MODULES -DJANET_NO_DOCSTRINGS -DJANET_NO_SOURCEMAPS
          -DJANET_NO_PROCESSES -DJANET_NO_ASSEMBLER -DJANET_NO_PEG
          -DJANET_NO_FFI -DJANET_NO_FILEWATCH -DJANET_REDUCED_OS
          -DJANET_NO_THREADS'

# shellcheck disable=SC2086
zig cc -target "$TARGET" -Oz -std=c99 \
    -ffunction-sections -fdata-sections -Wl,--gc-sections -Wl,-s \
    -I"$WORK/inc" $FEATURES \
    "$WORK/main.c" "$WORK/janet.c" -o "$OUT" $LIBS

echo "built $OUT ($TARGET, release)"
file "$OUT"
