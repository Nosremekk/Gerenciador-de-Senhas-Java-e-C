#define _POSIX_C_SOURCE 200809L
#include "pico_c_pinning.h"
#include "pico_c_mem.h"
#include <errno.h>
#include <fcntl.h>
#include <sodium.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PIN_MAGIC "PKPD01"
#define PIN_MAGIC_LEN 6u
#define PIN_FILE_BYTES (PIN_MAGIC_LEN + 32u)

static bool is_valid_alias(const char *alias) {
    if (!alias || alias[0] == '\0' || strlen(alias) > 48u) return false;
    for (size_t i = 0; alias[i] != '\0'; i++) {
        char c = alias[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

pico_c_err_t pico_c_pin_load(const char *dir_path, const char *alias,
                             uint8_t out_dev_pub[PICO_C_KEY_BYTES]) {
    if (!dir_path || !is_valid_alias(alias) || !out_dev_pub) return PICO_C_ERR_BAD_PARAM;

    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dfd < 0) {
        if (errno == ELOOP || errno == ENOTDIR) return PICO_C_ERR_SYMLINK;
        if (errno == ENOENT) return PICO_C_ERR_UNPINNED;
        return PICO_C_ERR_STORAGE;
    }

    char fname[64];
    snprintf(fname, sizeof(fname), "%s.pin", alias);
    int fd = openat(dfd, fname, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        close(dfd);
        if (errno == ELOOP) return PICO_C_ERR_SYMLINK;
        if (errno == ENOENT) return PICO_C_ERR_UNPINNED;
        return PICO_C_ERR_STORAGE;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != (off_t)PIN_FILE_BYTES ||
        (st.st_mode & 0077) != 0) {
        close(fd);
        close(dfd);
        return PICO_C_ERR_STORAGE;
    }

    uint8_t buf[PIN_FILE_BYTES + 1u];
    ssize_t r = read(fd, buf, sizeof(buf));
    close(fd);
    close(dfd);

    if (r != (ssize_t)PIN_FILE_BYTES || memcmp(buf, PIN_MAGIC, PIN_MAGIC_LEN) != 0 ||
        pico_c_is_all_zero(buf + PIN_MAGIC_LEN, 32u)) {
        pico_c_memzero(buf, sizeof(buf));
        return PICO_C_ERR_STORAGE;
    }

    memcpy(out_dev_pub, buf + PIN_MAGIC_LEN, 32u);
    pico_c_memzero(buf, sizeof(buf));
    return PICO_C_OK;
}

pico_c_err_t pico_c_pin_save(const char *dir_path, const char *alias,
                             const uint8_t dev_pub[PICO_C_KEY_BYTES], bool allow_initial) {
    if (!dir_path || !is_valid_alias(alias) || !dev_pub || pico_c_is_all_zero(dev_pub, 32u)) {
        return PICO_C_ERR_BAD_PARAM;
    }

    uint8_t existing[32];
    pico_c_err_t lerr = pico_c_pin_load(dir_path, alias, existing);
    if (lerr == PICO_C_OK) {
        bool match = pico_c_ct_eq(existing, dev_pub, 32u);
        pico_c_memzero(existing, sizeof(existing));
        return match ? PICO_C_OK : PICO_C_ERR_PIN_MISMATCH;
    }
    if (lerr != PICO_C_ERR_UNPINNED || !allow_initial) {
        return (lerr == PICO_C_ERR_UNPINNED) ? PICO_C_ERR_UNPINNED : lerr;
    }

    if (mkdir(dir_path, 0700) != 0 && errno != EEXIST) return PICO_C_ERR_STORAGE;
    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dfd < 0) return (errno == ELOOP) ? PICO_C_ERR_SYMLINK : PICO_C_ERR_STORAGE;

    char fname[64], tmpname[96];
    snprintf(fname, sizeof(fname), "%s.pin", alias);
    snprintf(tmpname, sizeof(tmpname), ".%s.tmp.%08x", fname, (unsigned)randombytes_random());

    int tfd = openat(dfd, tmpname, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (tfd < 0) {
        close(dfd);
        return (errno == ELOOP) ? PICO_C_ERR_SYMLINK : PICO_C_ERR_STORAGE;
    }

    uint8_t rec[PIN_FILE_BYTES];
    memcpy(rec, PIN_MAGIC, PIN_MAGIC_LEN);
    memcpy(rec + PIN_MAGIC_LEN, dev_pub, 32u);

    ssize_t w = write(tfd, rec, sizeof(rec));
    pico_c_memzero(rec, sizeof(rec));
    if (w != (ssize_t)sizeof(rec) || fchmod(tfd, 0600) != 0 || fsync(tfd) != 0) {
        close(tfd);
        unlinkat(dfd, tmpname, 0);
        close(dfd);
        return PICO_C_ERR_STORAGE;
    }
    close(tfd);

    if (renameat(dfd, tmpname, dfd, fname) != 0) {
        unlinkat(dfd, tmpname, 0);
        close(dfd);
        return PICO_C_ERR_STORAGE;
    }
    (void)fsync(dfd);
    close(dfd);
    return PICO_C_OK;
}
