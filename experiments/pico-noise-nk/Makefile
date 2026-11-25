CC = gcc
CFLAGS = -Wall -Wextra -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2
NOISE_DIR = $(HOME)/.cache/pico-noise-nk-deps/noise-c
NOISE_LIB = $(HOME)/.cache/pico-noise-nk-deps/build/libnoiseprotocol.a
LDFLAGS = -lsodium

all: host_primitives_bench host_nk_client host_ik_kk_exp

host_primitives_bench: host_primitives_bench.c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

host_nk_client: host_nk_client.c $(NOISE_LIB)
	$(CC) $(CFLAGS) -I$(NOISE_DIR)/include $< $(NOISE_LIB) -o $@ $(LDFLAGS)

host_ik_kk_exp: host_ik_kk_exp.c $(NOISE_LIB)
	$(CC) $(CFLAGS) -I$(NOISE_DIR)/include $< $(NOISE_LIB) -o $@ $(LDFLAGS)

run: host_primitives_bench
	./host_primitives_bench

clean:
	rm -f host_primitives_bench host_nk_client host_ik_kk_exp
