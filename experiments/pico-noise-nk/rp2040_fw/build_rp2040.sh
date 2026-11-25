#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROFILE="${1:-EXPERIMENTAL_DRBG}"
BOARD="${PICO_BOARD:-pico}"
BUILD_DIR="${BUILD_DIR:-$HOME/.cache/pico-noise-nk-deps/rp2040_build_${BOARD}_${PROFILE}}"

rm -rf "$BUILD_DIR"
export CXXFLAGS="${CXXFLAGS:-} -include cstdint"
/usr/bin/cmake -S "$SCRIPT_DIR" -B "$BUILD_DIR" -G Ninja \
    -DCMAKE_MAKE_PROGRAM=/usr/bin/ninja \
    -DPICO_SDK_FETCH_FROM_GIT=OFF \
    -DPICO_BOARD="$BOARD" \
    -DBUILD_PROFILE="$PROFILE"
/usr/bin/ninja -C "$BUILD_DIR"

if [ "$PROFILE" = "EXPERIMENTAL_TEST_ONLY" ]; then
    TARGET="pico_noise_ik_exp_TEST_ONLY"
elif [ "$PROFILE" = "EXPERIMENTAL_DRBG" ]; then
    TARGET="pico_noise_ik_exp_DRBG"
else
    TARGET="pico_noise_ik_secure_candidate"
fi

echo "=== Artefatos ($BOARD / $PROFILE) ==="
ls -lh "$BUILD_DIR/$TARGET.elf" "$BUILD_DIR/$TARGET.uf2" "$BUILD_DIR/$TARGET.bin" "$BUILD_DIR/$TARGET.elf.map"
/usr/bin/arm-none-eabi-size -A "$BUILD_DIR/$TARGET.elf"
/usr/bin/arm-none-eabi-size "$BUILD_DIR/$TARGET.elf"
sha256sum "$BUILD_DIR/$TARGET.elf" "$BUILD_DIR/$TARGET.uf2" "$BUILD_DIR/$TARGET.bin"
echo "=== Verificação de símbolos RNG ==="
/usr/bin/arm-none-eabi-nm "$BUILD_DIR/$TARGET.elf" | grep -E "noise_rand_bytes|pico_drbg_generate|pico_rosc_collect|test_state" || true
