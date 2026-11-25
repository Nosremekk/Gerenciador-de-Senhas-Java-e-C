cmake_minimum_required(VERSION 3.13)

set(PICO_BOARD pico CACHE STRING "Board type")
set(PICO_SDK_PATH "$ENV{HOME}/.cache/pico-noise-nk-deps/pico-sdk" CACHE PATH "Pico SDK")
set(NOISE_C_DIR "$ENV{HOME}/.cache/pico-noise-nk-deps/noise-c" CACHE PATH "Noise-C")
set(BUILD_PROFILE "CANDIDATE" CACHE STRING "CANDIDATE or CANDIDATE_TEST_SYNTH")

if(NOT PICO_BOARD STREQUAL "pico")
    message(FATAL_ERROR "firmware/pico requer PICO_BOARD=pico (recebido: ${PICO_BOARD})")
endif()

include(${PICO_SDK_PATH}/external/pico_sdk_import.cmake)

project(pico_candidate_firmware C CXX ASM)
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)

pico_sdk_init()

if(BUILD_PROFILE STREQUAL "CANDIDATE")
    set(IS_TEST_SYNTH 0)
    set(TARGET_NAME pico_candidate_fw)
elseif(BUILD_PROFILE STREQUAL "CANDIDATE_TEST_SYNTH")
    set(IS_TEST_SYNTH 1)
    set(TARGET_NAME pico_candidate_test_synth)
else()
    message(FATAL_ERROR "BUILD_PROFILE inválido: ${BUILD_PROFILE}. Use CANDIDATE ou CANDIDATE_TEST_SYNTH.")
endif()

set(NOISE_SOURCES
    ${NOISE_C_DIR}/src/protocol/cipherstate.c
    ${NOISE_C_DIR}/src/protocol/dhstate.c
    ${NOISE_C_DIR}/src/protocol/errors.c
    ${NOISE_C_DIR}/src/protocol/handshakestate.c
    ${NOISE_C_DIR}/src/protocol/hashstate.c
    ${NOISE_C_DIR}/src/protocol/internal.c
    ${NOISE_C_DIR}/src/protocol/names.c
    ${NOISE_C_DIR}/src/protocol/patterns.c
    ${NOISE_C_DIR}/src/protocol/randstate.c
    ${NOISE_C_DIR}/src/protocol/signstate.c
    ${NOISE_C_DIR}/src/protocol/symmetricstate.c
    ${NOISE_C_DIR}/src/protocol/util.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/pico_rng_bridge.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/pico_drbg.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/pico_rosc.c
    ${NOISE_C_DIR}/src/backend/ref/cipher-aesgcm.c
    ${NOISE_C_DIR}/src/backend/ref/cipher-chachapoly.c
    ${NOISE_C_DIR}/src/backend/ref/dh-curve25519.c
    ${NOISE_C_DIR}/src/backend/ref/dh-curve448.c
    ${NOISE_C_DIR}/src/backend/ref/dh-newhope.c
    ${NOISE_C_DIR}/src/backend/ref/hash-blake2b.c
    ${NOISE_C_DIR}/src/backend/ref/hash-blake2s.c
    ${NOISE_C_DIR}/src/backend/ref/hash-sha256.c
    ${NOISE_C_DIR}/src/backend/ref/hash-sha512.c
    ${NOISE_C_DIR}/src/backend/ref/sign-ed25519.c
    ${NOISE_C_DIR}/src/crypto/aes/rijndael-alg-fst.c
    ${NOISE_C_DIR}/src/crypto/blake2/blake2b.c
    ${NOISE_C_DIR}/src/crypto/blake2/blake2s.c
    ${NOISE_C_DIR}/src/crypto/chacha/chacha.c
    ${NOISE_C_DIR}/src/crypto/curve448/curve448.c
    ${NOISE_C_DIR}/src/crypto/donna/poly1305-donna.c
    ${NOISE_C_DIR}/src/crypto/ed25519/ed25519.c
    ${NOISE_C_DIR}/src/crypto/ghash/ghash.c
    ${NOISE_C_DIR}/src/crypto/goldilocks/src/p448/arch_32/p448.c
    ${NOISE_C_DIR}/src/crypto/newhope/batcher.c
    ${NOISE_C_DIR}/src/crypto/newhope/crypto_stream_chacha20.c
    ${NOISE_C_DIR}/src/crypto/newhope/error_correction.c
    ${NOISE_C_DIR}/src/crypto/newhope/fips202.c
    ${NOISE_C_DIR}/src/crypto/newhope/newhope.c
    ${NOISE_C_DIR}/src/crypto/newhope/ntt.c
    ${NOISE_C_DIR}/src/crypto/newhope/poly.c
    ${NOISE_C_DIR}/src/crypto/newhope/precomp.c
    ${NOISE_C_DIR}/src/crypto/newhope/reduce.c
    ${NOISE_C_DIR}/src/crypto/sha2/sha256.c
    ${NOISE_C_DIR}/src/crypto/sha2/sha512.c
)

add_library(noise_pico_cand STATIC ${NOISE_SOURCES})
target_compile_definitions(noise_pico_cand PUBLIC
    ED25519_CUSTOMHASH
    ED25519_CUSTOMRANDOM
    PROFILE_CANDIDATE=1
    PROFILE_CANDIDATE_TEST_SYNTH=${IS_TEST_SYNTH}
)
target_include_directories(noise_pico_cand PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/compat_inc
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${NOISE_C_DIR}/include
    ${NOISE_C_DIR}/src
    ${NOISE_C_DIR}/src/protocol
    ${NOISE_C_DIR}/src/crypto/goldilocks/src/include
    ${NOISE_C_DIR}/src/crypto/goldilocks/src/p448
    ${NOISE_C_DIR}/src/crypto/goldilocks/src/p448/arch_32
)
target_compile_options(noise_pico_cand PRIVATE -Os -w)
target_link_libraries(noise_pico_cand PUBLIC pico_stdlib)

add_executable(${TARGET_NAME}
    src/main.c
    src/pico_protocol.c
    src/pico_persist.c
    src/pico_allowlist.c
    src/pico_led.c
    src/bootsel_btn.c
    src/crypto_selftest.c
)
target_link_libraries(${TARGET_NAME} PRIVATE
    noise_pico_cand
    pico_stdlib
    hardware_gpio
    hardware_flash
    hardware_sync
)
target_compile_options(${TARGET_NAME} PRIVATE -Os -Wall -Wextra -Werror)
target_link_options(${TARGET_NAME} PRIVATE "-Wl,-Map=${CMAKE_CURRENT_BINARY_DIR}/${TARGET_NAME}.map")

pico_enable_stdio_usb(${TARGET_NAME} 1)
pico_enable_stdio_uart(${TARGET_NAME} 0)
pico_add_extra_outputs(${TARGET_NAME})
