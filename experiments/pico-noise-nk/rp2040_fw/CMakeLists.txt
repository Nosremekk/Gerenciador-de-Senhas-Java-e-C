cmake_minimum_required(VERSION 3.13)

set(PICO_BOARD pico CACHE STRING "Board type")
set(PICO_SDK_PATH "$ENV{HOME}/.cache/pico-noise-nk-deps/pico-sdk" CACHE PATH "Pico SDK")
set(NOISE_C_DIR "$ENV{HOME}/.cache/pico-noise-nk-deps/noise-c" CACHE PATH "Noise-C")
set(BUILD_PROFILE "EXPERIMENTAL_DRBG" CACHE STRING "EXPERIMENTAL_TEST_ONLY, EXPERIMENTAL_DRBG or SECURE_CANDIDATE")

include(${PICO_SDK_PATH}/external/pico_sdk_import.cmake)

project(pico_noise_ik_exp C CXX ASM)
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)

pico_sdk_init()

if(BUILD_PROFILE STREQUAL "EXPERIMENTAL_TEST_ONLY")
    set(IS_EXP_TEST 1)
    set(IS_EXP_DRBG 0)
    set(IS_SEC_CAND 0)
    set(TARGET_NAME pico_noise_ik_exp_TEST_ONLY)
elseif(BUILD_PROFILE STREQUAL "EXPERIMENTAL_DRBG")
    set(IS_EXP_TEST 0)
    set(IS_EXP_DRBG 1)
    set(IS_SEC_CAND 0)
    set(TARGET_NAME pico_noise_ik_exp_DRBG)
elseif(BUILD_PROFILE STREQUAL "SECURE_CANDIDATE")
    set(IS_EXP_TEST 0)
    set(IS_EXP_DRBG 0)
    set(IS_SEC_CAND 1)
    set(TARGET_NAME pico_noise_ik_secure_candidate)
else()
    message(FATAL_ERROR "BUILD_PROFILE inválido: ${BUILD_PROFILE}. Use EXPERIMENTAL_TEST_ONLY, EXPERIMENTAL_DRBG ou SECURE_CANDIDATE.")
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
    ${CMAKE_CURRENT_SOURCE_DIR}/noise_rand_exp.c
    ${CMAKE_CURRENT_SOURCE_DIR}/pico_drbg.c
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

add_library(noise_rp2040 STATIC ${NOISE_SOURCES})
target_compile_definitions(noise_rp2040 PUBLIC
    ED25519_CUSTOMHASH
    ED25519_CUSTOMRANDOM
    PROFILE_EXPERIMENTAL_TEST_ONLY=${IS_EXP_TEST}
    PROFILE_EXPERIMENTAL_DRBG=${IS_EXP_DRBG}
    PROFILE_SECURE_CANDIDATE=${IS_SEC_CAND}
    EXP_ALLOW_SYNTH_TEST_RNG=${IS_EXP_TEST}
)
target_include_directories(noise_rp2040 PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/compat_inc
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${NOISE_C_DIR}/include
    ${NOISE_C_DIR}/src
    ${NOISE_C_DIR}/src/protocol
    ${NOISE_C_DIR}/src/crypto/goldilocks/src/include
    ${NOISE_C_DIR}/src/crypto/goldilocks/src/p448
    ${NOISE_C_DIR}/src/crypto/goldilocks/src/p448/arch_32
)
target_compile_options(noise_rp2040 PRIVATE -Os -w)
target_link_libraries(noise_rp2040 PUBLIC pico_stdlib)

add_executable(${TARGET_NAME}
    main.c
    pico_led.c
    bootsel_btn.c
    crypto_selftest.c
    pico_persist.c
    pico_rosc.c
)
target_link_libraries(${TARGET_NAME} PRIVATE
    noise_rp2040
    pico_stdlib
    hardware_gpio
    hardware_flash
    hardware_sync
)
if(PICO_BOARD STREQUAL "pico_w")
    target_link_libraries(${TARGET_NAME} PRIVATE pico_cyw43_arch_none)
endif()
target_compile_options(${TARGET_NAME} PRIVATE -Os -Wall -Wextra)
target_link_options(${TARGET_NAME} PRIVATE "-Wl,-Map=${CMAKE_CURRENT_BINARY_DIR}/${TARGET_NAME}.map")

pico_enable_stdio_usb(${TARGET_NAME} 1)
pico_enable_stdio_uart(${TARGET_NAME} 0)
pico_add_extra_outputs(${TARGET_NAME})
