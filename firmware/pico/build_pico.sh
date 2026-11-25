#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROFILE="${1:-CANDIDATE}"
BUILD_DIR="${BUILD_DIR:-$HOME/.cache/pico-noise-nk-deps/pico_fw_build_${PROFILE}}"

rm -rf "$BUILD_DIR"
export CXXFLAGS="${CXXFLAGS:-} -include cstdint"
/usr/bin/cmake -S "$SCRIPT_DIR" -B "$BUILD_DIR" -G Ninja \
    -DCMAKE_MAKE_PROGRAM=/usr/bin/ninja \
    -DPICO_SDK_FETCH_FROM_GIT=OFF \
    -DPICO_BOARD=pico \
    -DBUILD_PROFILE="$PROFILE"
/usr/bin/ninja -C "$BUILD_DIR"

if [ "$PROFILE" = "CANDIDATE_TEST_SYNTH" ]; then
    TARGET="pico_candidate_test_synth"
else
    TARGET="pico_candidate_fw"
fi

echo "=== Artefatos firmware/pico ($PROFILE) ==="
ls -lh "$BUILD_DIR/$TARGET.elf" "$BUILD_DIR/$TARGET.uf2" "$BUILD_DIR/$TARGET.bin" "$BUILD_DIR/$TARGET.elf.map"
/usr/bin/arm-none-eabi-size -A "$BUILD_DIR/$TARGET.elf"
/usr/bin/arm-none-eabi-size "$BUILD_DIR/$TARGET.elf"
sha256sum "$BUILD_DIR/$TARGET.elf" "$BUILD_DIR/$TARGET.uf2" "$BUILD_DIR/$TARGET.bin"
echo "=== Verificação de símbolos ($PROFILE) ==="
/usr/bin/arm-none-eabi-nm "$BUILD_DIR/$TARGET.elf" | grep -E "noise_rand_bytes|pico_drbg_generate|pico_rosc_collect|bootsel_read_raw|pico_proto_handle_msg1" || true
/usr/bin/arm-none-eabi-nm "$BUILD_DIR/$TARGET.elf" | grep -E "cyw43|test_state|SYNTH_KHW" || echo "NO_CYW43_NO_TEST_RNG_NO_SYNTH_KHW"
