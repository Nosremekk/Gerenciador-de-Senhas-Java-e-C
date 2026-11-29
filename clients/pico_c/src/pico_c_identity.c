#define _POSIX_C_SOURCE 200809L
#include "pico_c_identity.h"
#include "pico_c_mem.h"
#include <errno.h>
#include <fcntl.h>
#include <sodium.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define ID_MAGIC "PKHI01"
#define ID_MAGIC_LEN 6u
#define ID_FILE_BYTES (ID_MAGIC_LEN + 32u + 32u)

static bool is_valid_name(const char *name) {
    if (!name || name[0] == '\0' || strlen(name) > 48u) return false;
    for (size_t i = 0; name[i] != '\0'; i++) {
        char c = name[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static pico_c_err_t open_secure_dir(const char *dir_path, int *out_dfd) {
    if (!dir_path || dir_path[0] == '\0' || !out_dfd) return PICO_C_ERR_BAD_PARAM;
    if (mkdir(dir_path, 0700) != 0 && errno != EEXIST) {
        return PICO_C_ERR_STORAGE;
    }
    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dfd < 0) {
        if (errno == ELOOP || errno == ENOTDIR) return PICO_C_ERR_SYMLINK;
        return PICO_C_ERR_STORAGE;
    }
    struct stat dst;
    if (fstat(dfd, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        close(dfd);
        return PICO_C_ERR_STORAGE;
    }
    *out_dfd = dfd;
    return PICO_C_OK;
}

static pico_c_err_t write_atomic_0600(int dfd, const char *filename, const uint8_t *buf, size_t len) {
    char tmpname[96];
    uint32_t rnd = randombytes_random();
    int tn = snprintf(tmpname, sizeof(tmpname), ".%s.tmp.%08x", filename, (unsigned)rnd);
    if (tn <= 0 || (size_t)tn >= sizeof(tmpname)) return PICO_C_ERR_BAD_PARAM;

    int tfd = openat(dfd, tmpname, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (tfd < 0) {
        if (errno == ELOOP) return PICO_C_ERR_SYMLINK;
        return PICO_C_ERR_STORAGE;
    }

    size_t written = 0u;
    while (written < len) {
        ssize_t w = write(tfd, buf + written, len - written);
        if (w > 0) {
            written += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        close(tfd);
        unlinkat(dfd, tmpname, 0);
        return PICO_C_ERR_STORAGE;
    }
    if (fchmod(tfd, 0600) != 0 || fsync(tfd) != 0) {
        close(tfd);
        unlinkat(dfd, tmpname, 0);
        return PICO_C_ERR_STORAGE;
    }
    close(tfd);

    if (renameat(dfd, tmpname, dfd, filename) != 0) {
        unlinkat(dfd, tmpname, 0);
        return PICO_C_ERR_STORAGE;
    }
    (void)fsync(dfd);
    return PICO_C_OK;
}

pico_c_err_t pico_c_identity_generate_and_save(const char *dir_path, const char *name,
                                               uint8_t out_pub[PICO_C_KEY_BYTES]) {
    if (!is_valid_name(name) || !out_pub) return PICO_C_ERR_BAD_PARAM;

    int dfd = -1;
    pico_c_err_t err = open_secure_dir(dir_path, &dfd);
    if (err != PICO_C_OK) return err;

    char fname[64];
    snprintf(fname, sizeof(fname), "%s.id", name);

    uint8_t priv[32], pub[32], rec[ID_FILE_BYTES];
    pico_c_mlock(priv, sizeof(priv));
    randombytes_buf(priv, sizeof(priv));
    priv[0] &= 248u;
    priv[31] &= 127u;
    priv[31] |= 64u;
    if (crypto_scalarmult_curve25519_base(pub, priv) != 0 ||
        pico_c_is_all_zero(pub, 32u)) {
        pico_c_memzero(priv, sizeof(priv));
        pico_c_munlock(priv, sizeof(priv));
        close(dfd);
        return PICO_C_ERR_CRYPTO;
    }

    memcpy(rec, ID_MAGIC, ID_MAGIC_LEN);
    memcpy(rec + ID_MAGIC_LEN, priv, 32u);
    memcpy(rec + ID_MAGIC_LEN + 32u, pub, 32u);

    err = write_atomic_0600(dfd, fname, rec, sizeof(rec));
    if (err == PICO_C_OK) {
        memcpy(out_pub, pub, 32u);
    }
    pico_c_memzero(rec, sizeof(rec));
    pico_c_memzero(priv, sizeof(priv));
    pico_c_munlock(priv, sizeof(priv));
    close(dfd);
    return err;
}

pico_c_err_t pico_c_id_load_keypair(const char *dir_path, const char *name,
                                    uint8_t out_priv[PICO_C_KEY_BYTES],
                                    uint8_t out_pub[PICO_C_KEY_BYTES]) {
    if (!is_valid_name(name) || !out_priv || !out_pub) return PICO_C_ERR_BAD_PARAM;

    int dfd = -1;
    pico_c_err_t err = open_secure_dir(dir_path, &dfd);
    if (err != PICO_C_OK) return err;

    char fname[64];
    snprintf(fname, sizeof(fname), "%s.id", name);

    int fd = openat(dfd, fname, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        close(dfd);
        if (errno == ELOOP) return PICO_C_ERR_SYMLINK;
        return PICO_C_ERR_STORAGE;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != (off_t)ID_FILE_BYTES) {
        close(fd);
        close(dfd);
        return PICO_C_ERR_STORAGE;
    }
    if ((st.st_mode & 0077) != 0) {
        /* Permissões excessivas (grupo/outros) */
        close(fd);
        close(dfd);
        return PICO_C_ERR_STORAGE;
    }

    uint8_t rec[ID_FILE_BYTES + 1u];
    pico_c_mlock(rec, sizeof(rec));
    size_t got = 0u;
    while (got < ID_FILE_BYTES) {
        ssize_t r = read(fd, rec + got, sizeof(rec) - got);
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (r == 0) break;
        if (errno == EINTR) continue;
        pico_c_memzero(rec, sizeof(rec));
        pico_c_munlock(rec, sizeof(rec));
        close(fd);
        close(dfd);
        return PICO_C_ERR_STORAGE;
    }
    close(fd);
    close(dfd);

    if (got != ID_FILE_BYTES || memcmp(rec, ID_MAGIC, ID_MAGIC_LEN) != 0) {
        pico_c_memzero(rec, sizeof(rec));
        pico_c_munlock(rec, sizeof(rec));
        return PICO_C_ERR_STORAGE;
    }

    uint8_t derived_pub[32];
    if (crypto_scalarmult_curve25519_base(derived_pub, rec + ID_MAGIC_LEN) != 0 ||
        !pico_c_ct_eq(derived_pub, rec + ID_MAGIC_LEN + 32u, 32u)) {
        pico_c_memzero(derived_pub, sizeof(derived_pub));
        pico_c_memzero(rec, sizeof(rec));
        pico_c_munlock(rec, sizeof(rec));
        return PICO_C_ERR_CRYPTO;
    }

    memcpy(out_priv, rec + ID_MAGIC_LEN, 32u);
    memcpy(out_pub, derived_pub, 32u);
    pico_c_memzero(derived_pub, sizeof(derived_pub));
    pico_c_memzero(rec, sizeof(rec));
    pico_c_munlock(rec, sizeof(rec));
    return PICO_C_OK;
}

pico_c_err_t pico_c_identity_read_public(const char *dir_path, const char *name,
                                         uint8_t out_pub[PICO_C_KEY_BYTES]) {
    uint8_t priv[32];
    pico_c_mlock(priv, sizeof(priv));
    pico_c_err_t err = pico_c_id_load_keypair(dir_path, name, priv, out_pub);
    pico_c_memzero(priv, sizeof(priv));
    pico_c_munlock(priv, sizeof(priv));
    return err;
}
