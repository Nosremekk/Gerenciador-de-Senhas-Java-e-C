CC = gcc
CFLAGS = -Wall -Wextra -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat -Wformat-security -fPIE -I. -Icrypto_v2 -Ihardware_v2 -Irecovery_v2 -Imigration_v2 $(shell pkg-config --cflags libsodium)
LDFLAGS = -Wl,-z,relro,-z,now -Wl,-z,noexecstack -pie
LIBS = $(shell pkg-config --libs libsodium)
PREFIX ?= $(HOME)/.local/bin
TARGET = gerenciador_senhas
TEST_TARGET = ../tests/test_crypto_v2

CRYPTO_V2_OBJS = crypto_v2/hkdf.o crypto_v2/recovery_key.o crypto_v2/key_wrapping.o crypto_v2/vault_v2.o
RECORD_V2_OBJS = crypto_v2/record_payload_v2.o
HARDWARE_V2_OBJS = hardware_v2/protocol_v2.o hardware_v2/serial_transport_v2.o hardware_v2/hardware_v2.o
RECOVERY_V2_OBJS = recovery_v2/recovery.o recovery_v2/recovery_session.o recovery_v2/reprovision.o
MIGRATION_V2_OBJS = migration_v2/migration_journal.o migration_v2/migration.o
V1_SUPPORT_OBJS = registro.o hardware.o util.o
TEST_HW_TARGET = ../tests/test_hardware_v2_c
TEST_RECOVERY_TARGET = ../tests/test_recovery_v2
CRASH_HELPER_TARGET = ../tests/helper_crash_reprovision
TEST_MIGRATION_TARGET = ../tests/test_migration_v2
CRASH_MIGRATION_HELPER = ../tests/helper_crash_migration

V2_SERVICE_OBJS = vault_service_v2.o ipc_v2.o
ALL_MAIN_OBJS = main.o registro.o arquivo.o autenticacao.o operacoes.o util.o auditoria.o hardware.o transacao.o $(CRYPTO_V2_OBJS) $(RECORD_V2_OBJS) $(HARDWARE_V2_OBJS) $(RECOVERY_V2_OBJS) $(MIGRATION_V2_OBJS) $(V2_SERVICE_OBJS)

.PHONY: all install uninstall clean sanitize test_v2 test_v2_sanitize clean_v2 test_hw_v2 test_hw_v2_sanitize test_recovery_v2 test_recovery_v2_sanitize crash_helper test_migration_v2 test_migration_v2_sanitize crash_migration_helper test_ipc_v2 test_ipc_v2_sanitize

all: $(TARGET)

$(TARGET): $(ALL_MAIN_OBJS)
	$(CC) $(CFLAGS) $(ALL_MAIN_OBJS) -o $(TARGET) $(LDFLAGS) $(LIBS)

sanitize: CFLAGS += -fsanitize=address,undefined -g
sanitize: LDFLAGS += -fsanitize=address,undefined
sanitize: clean all

main.o: main.c registro.h arquivo.h autenticacao.h operacoes.h auditoria.h transacao.h ipc_v2.h
	$(CC) $(CFLAGS) -c main.c

vault_service_v2.o: vault_service_v2.c vault_service_v2.h registro.h arquivo.h auditoria.h crypto_v2/hkdf.h crypto_v2/key_wrapping.h crypto_v2/record_payload_v2.h crypto_v2/vault_v2.h hardware_v2/hardware_v2.h recovery_v2/recovery.h recovery_v2/recovery_session.h recovery_v2/reprovision.h migration_v2/migration.h
	$(CC) $(CFLAGS) -c vault_service_v2.c

ipc_v2.o: ipc_v2.c ipc_v2.h vault_service_v2.h registro.h arquivo.h autenticacao.h auditoria.h transacao.h
	$(CC) $(CFLAGS) -c ipc_v2.c

registro.o: registro.c registro.h
	$(CC) $(CFLAGS) -c registro.c

arquivo.o: arquivo.c arquivo.h registro.h autenticacao.h
	$(CC) $(CFLAGS) -c arquivo.c

autenticacao.o: autenticacao.c autenticacao.h util.h arquivo.h hardware.h transacao.h
	$(CC) $(CFLAGS) -c autenticacao.c

hardware.o: hardware.c hardware.h
	$(CC) $(CFLAGS) -c hardware.c

transacao.o: transacao.c transacao.h arquivo.h autenticacao.h registro.h
	$(CC) $(CFLAGS) -c transacao.c

operacoes.o: operacoes.c operacoes.h registro.h arquivo.h util.h auditoria.h
	$(CC) $(CFLAGS) -c operacoes.c

util.o: util.c util.h
	$(CC) $(CFLAGS) -c util.c

auditoria.o: auditoria.c auditoria.h registro.h
	$(CC) $(CFLAGS) -c auditoria.c

install: $(TARGET)
	mkdir -p $(PREFIX)
	install -m 755 $(TARGET) $(PREFIX)/$(TARGET)

uninstall:
	rm -f $(PREFIX)/$(TARGET)

clean:
	rm -f *.o crypto_v2/*.o hardware_v2/*.o recovery_v2/*.o migration_v2/*.o $(TARGET) $(TEST_TARGET) $(TEST_HW_TARGET) $(TEST_RECOVERY_TARGET) $(CRASH_HELPER_TARGET) $(TEST_MIGRATION_TARGET) $(CRASH_MIGRATION_HELPER)

clean_v2:
	rm -f *.o crypto_v2/*.o hardware_v2/*.o recovery_v2/*.o migration_v2/*.o $(TEST_TARGET) $(TEST_HW_TARGET) $(TEST_RECOVERY_TARGET) $(CRASH_HELPER_TARGET) $(TEST_MIGRATION_TARGET) $(CRASH_MIGRATION_HELPER)

crypto_v2/%.o: crypto_v2/%.c
	@mkdir -p crypto_v2
	$(CC) $(CFLAGS) -c $< -o $@

hardware_v2/%.o: hardware_v2/%.c
	@mkdir -p hardware_v2
	$(CC) $(CFLAGS) -c $< -o $@

recovery_v2/%.o: recovery_v2/%.c
	@mkdir -p recovery_v2
	$(CC) $(CFLAGS) -c $< -o $@

migration_v2/%.o: migration_v2/%.c
	@mkdir -p migration_v2
	$(CC) $(CFLAGS) -c $< -o $@

test_v2: clean_v2 $(CRYPTO_V2_OBJS)
	$(CC) $(CFLAGS) ../tests/test_crypto_v2.c $(CRYPTO_V2_OBJS) -o $(TEST_TARGET) $(LDFLAGS) $(LIBS)
	$(TEST_TARGET)

test_v2_sanitize: CFLAGS += -fsanitize=address,undefined -g
test_v2_sanitize: LDFLAGS += -fsanitize=address,undefined
test_v2_sanitize: test_v2

test_hw_v2: clean_v2 $(HARDWARE_V2_OBJS) $(CRYPTO_V2_OBJS)
	$(CC) $(CFLAGS) ../tests/test_hardware_v2_c.c $(HARDWARE_V2_OBJS) $(CRYPTO_V2_OBJS) -o $(TEST_HW_TARGET) $(LDFLAGS) $(LIBS)
	$(TEST_HW_TARGET)

test_hw_v2_sanitize: CFLAGS += -fsanitize=address,undefined -g
test_hw_v2_sanitize: LDFLAGS += -fsanitize=address,undefined
test_hw_v2_sanitize: test_hw_v2

test_recovery_v2: clean_v2 $(HARDWARE_V2_OBJS) $(CRYPTO_V2_OBJS) $(RECOVERY_V2_OBJS)
	$(CC) $(CFLAGS) ../tests/test_recovery_v2.c $(HARDWARE_V2_OBJS) $(CRYPTO_V2_OBJS) $(RECOVERY_V2_OBJS) -o $(TEST_RECOVERY_TARGET) $(LDFLAGS) $(LIBS)
	$(TEST_RECOVERY_TARGET)

test_recovery_v2_sanitize: CFLAGS += -fsanitize=address,undefined -g
test_recovery_v2_sanitize: LDFLAGS += -fsanitize=address,undefined
test_recovery_v2_sanitize: test_recovery_v2

crash_helper: clean_v2 $(HARDWARE_V2_OBJS) $(CRYPTO_V2_OBJS) $(RECOVERY_V2_OBJS)
	$(CC) $(CFLAGS) ../tests/helper_crash_reprovision.c $(HARDWARE_V2_OBJS) $(CRYPTO_V2_OBJS) $(RECOVERY_V2_OBJS) -o $(CRASH_HELPER_TARGET) $(LDFLAGS) $(LIBS)

test_migration_v2: clean_v2 $(V1_SUPPORT_OBJS) $(HARDWARE_V2_OBJS) $(CRYPTO_V2_OBJS) $(RECORD_V2_OBJS) $(RECOVERY_V2_OBJS) $(MIGRATION_V2_OBJS)
	$(CC) $(CFLAGS) ../tests/test_migration_v2.c $(V1_SUPPORT_OBJS) $(HARDWARE_V2_OBJS) $(CRYPTO_V2_OBJS) $(RECORD_V2_OBJS) $(RECOVERY_V2_OBJS) $(MIGRATION_V2_OBJS) -o $(TEST_MIGRATION_TARGET) $(LDFLAGS) $(LIBS)
	$(TEST_MIGRATION_TARGET)

test_migration_v2_sanitize: CFLAGS += -fsanitize=address,undefined -g
test_migration_v2_sanitize: LDFLAGS += -fsanitize=address,undefined
test_migration_v2_sanitize: test_migration_v2

crash_migration_helper: clean_v2 $(V1_SUPPORT_OBJS) $(HARDWARE_V2_OBJS) $(CRYPTO_V2_OBJS) $(RECORD_V2_OBJS) $(RECOVERY_V2_OBJS) $(MIGRATION_V2_OBJS)
	$(CC) $(CFLAGS) ../tests/helper_crash_migration.c $(V1_SUPPORT_OBJS) $(HARDWARE_V2_OBJS) $(CRYPTO_V2_OBJS) $(RECORD_V2_OBJS) $(RECOVERY_V2_OBJS) $(MIGRATION_V2_OBJS) -o $(CRASH_MIGRATION_HELPER) $(LDFLAGS) $(LIBS)

test_ipc_v2: $(TARGET)
	python3 ../tests/test_ipc_v2.py

test_ipc_v2_sanitize:
	$(MAKE) clean
	$(MAKE) CFLAGS="$(CFLAGS) -fsanitize=address,undefined -g" LDFLAGS="$(LDFLAGS) -fsanitize=address,undefined" all
	python3 ../tests/test_ipc_v2.py

