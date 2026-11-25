cmake_minimum_required(VERSION 3.13)

# Esqueleto experimental para Raspberry Pi Pico W (RP2040).
# Bloqueado até autorização e instalação de pico-sdk + arm-none-eabi-gcc + Noise-C.

if(NOT DEFINED ENV{PICO_SDK_PATH} AND NOT DEFINED PICO_SDK_PATH)
    message(FATAL_ERROR "PICO_SDK_PATH não definido. Instale pico-sdk antes da compilação cruzada.")
endif()

set(PICO_BOARD pico_w CACHE STRING "Board type")
include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)

project(pico_noise_nk_exp C CXX ASM)
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)

pico_sdk_init()
message(STATUS "Esqueleto experimental Pico SDK inicializado; adicione target após integrar Noise-C.")
