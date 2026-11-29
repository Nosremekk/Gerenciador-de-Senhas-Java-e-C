CC ?= gcc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror
SAN_FLAGS = -O1 -g -fsanitize=address,undefined,leak -fno-omit-frame-pointer

NOISE_C_DIR ?= $(HOME)/.cache/pico-noise-nk-deps/noise-c
NOISE_C_LIB ?= $(shell find "$(HOME)/.cache/pico-noise-nk-deps" -name "libnoiseprotocol.a" 2>/dev/null | head -n 1)

SODIUM_CFLAGS := $(shell pkg-config --cflags libsodium 2>/dev/null)
SODIUM_LIBS   := $(shell pkg-config --libs libsodium 2>/dev/null || echo -lsodium)

INC = -Iinclude -Isrc -I"$(NOISE_C_DIR)/include"
SRCS = src/pico_c_mem.c \
       src/pico_c_framing.c \
       src/pico_c_transport.c \
       src/pico_c_identity.c \
       src/pico_c_pinning.c \
       src/pico_c_noise.c \
       src/pico_c_client.c

all: pico_c_cli test_pico_c_client

pico_c_cli: $(SRCS) src/pico_c_cli.c
	$(CC) $(CFLAGS) $(INC) $(SODIUM_CFLAGS) $^ "$(NOISE_C_LIB)" $(SODIUM_LIBS) -o $@

test_pico_c_client: $(SRCS) tests/test_pico_c_client.c
	$(CC) $(CFLAGS) $(SAN_FLAGS) $(INC) $(SODIUM_CFLAGS) $^ "$(NOISE_C_LIB)" $(SODIUM_LIBS) -o $@

test: test_pico_c_client
	./test_pico_c_client

clean:
	rm -f pico_c_cli test_pico_c_client

.PHONY: all test clean
