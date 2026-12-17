#!/usr/bin/env bash
set -euo pipefail

# Constrói libnoiseprotocol.a com -fPIC para integração com core/ (-fPIE -pie).
# Noise-C: commit cfe25410979a87391bb9ac8d4d4bef64e9f268c6 (Licença MIT)
NOISE_DIR="${NOISE_C_DIR:-$HOME/.cache/pico-noise-nk-deps/noise-c}"
OUT_DIR="${NOISE_C_PIC_OUT:-$HOME/.cache/pico-noise-nk-deps/build-pic}"

if [ ! -d "$NOISE_DIR/src" ]; then
    echo "ERRO: NOISE_C_DIR não encontrado em $NOISE_DIR" >&2
    exit 1
fi

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

OBJS=()
idx=0
for src in \
  "$NOISE_DIR"/src/protocol/*.c \
  "$NOISE_DIR"/src/backend/sodium/*.c \
  "$NOISE_DIR"/src/backend/ref/dh-curve448.c \
  "$NOISE_DIR"/src/backend/ref/dh-newhope.c \
  "$NOISE_DIR"/src/backend/ref/hash-blake2s.c \
  "$NOISE_DIR"/src/backend/ref/cipher-aesgcm.c \
  "$NOISE_DIR"/src/crypto/aes/*.c \
  "$NOISE_DIR"/src/crypto/ghash/*.c \
  "$NOISE_DIR"/src/crypto/blake2/blake2s.c \
  "$NOISE_DIR"/src/crypto/curve448/*.c \
  "$NOISE_DIR"/src/crypto/goldilocks/src/*.c \
  "$NOISE_DIR"/src/crypto/goldilocks/src/p448/*.c \
  "$NOISE_DIR"/src/crypto/goldilocks/src/p448/arch_32/*.c \
  "$NOISE_DIR"/src/crypto/newhope/*.c \
  "$NOISE_DIR"/src/crypto/sha2/*.c; do
    [ -f "$src" ] || continue
    obj="$OUT_DIR/o_${idx}.o"
    idx=$((idx + 1))
    EXTRA=()
    case "$src" in
        */src/protocol/*|*/src/backend/sodium/*) EXTRA=(-include sodium.h) ;;
    esac
    gcc -std=gnu11 -O2 -fPIC -D_DEFAULT_SOURCE -DUSE_LIBSODIUM=1 "${EXTRA[@]}" \
      -I"$NOISE_DIR/include" -I"$NOISE_DIR/src" -I"$NOISE_DIR/src/protocol" \
      -I"$NOISE_DIR/src/crypto/goldilocks/include" \
      -I"$NOISE_DIR/src/crypto/goldilocks/src/include" \
      -I"$NOISE_DIR/src/crypto/goldilocks/src/p448" \
      -I"$NOISE_DIR/src/crypto/goldilocks/src/p448/arch_32" \
      -c "$src" -o "$obj"
    OBJS+=("$obj")
done

ar rcs "$OUT_DIR/libnoiseprotocol.a" "${OBJS[@]}"
echo "[OK] $OUT_DIR/libnoiseprotocol.a gerado."
