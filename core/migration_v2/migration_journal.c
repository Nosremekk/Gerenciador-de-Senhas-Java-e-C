#include "migration_journal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <libgen.h>

static uint32_t calc_crc32(const uint8_t *data, size_t length) {
    uint32_t crc = 0xFFFFFFFF;
    for (size_t i = 0; i < length; i++) {
        crc ^= data[i];
        for (int j = 0; j < 8; j++) {
            crc = (crc >> 1) ^ (0xEDB88320 & -(crc & 1));
        }
    }
    return ~crc;
}

static int fsync_parent_dir(const char *path) {
    char dir_copy[1024];
    strncpy(dir_copy, path, sizeof(dir_copy) - 1);
    dir_copy[sizeof(dir_copy) - 1] = '\0';

    char *dir_name = dirname(dir_copy);
    int dir_fd = open(dir_name, O_RDONLY | O_DIRECTORY);
    if (dir_fd != -1) {
        fsync(dir_fd);
        close(dir_fd);
        return 0;
    }
    return -1;
}

int migration_journal_write(const char *journal_path, const MigrationJournal *journal) {
    if (journal_path == NULL || journal == NULL) {
        return MIGRATION_JOURNAL_ERR_NULL_PARAM;
    }

    MigrationJournal j = *journal;
    memcpy(j.magic, MIGRATION_JOURNAL_MAGIC, MIGRATION_JOURNAL_MAGIC_LEN);
    j.version = MIGRATION_JOURNAL_VERSION;

    /* Calcula CRC32 sobre todos os campos exceto o campo crc32 final */
    size_t payload_len = offsetof(MigrationJournal, crc32);
    j.crc32 = calc_crc32((const uint8_t *)&j, payload_len);

    char tmp_path[1024];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", journal_path);

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd == -1) {
        return MIGRATION_JOURNAL_ERR_IO;
    }
    fchmod(fd, 0600);

    ssize_t written = write(fd, &j, sizeof(j));
    if (written != (ssize_t)sizeof(j)) {
        close(fd);
        unlink(tmp_path);
        return MIGRATION_JOURNAL_ERR_IO;
    }

    if (fsync(fd) != 0) {
        close(fd);
        unlink(tmp_path);
        return MIGRATION_JOURNAL_ERR_IO;
    }
    close(fd);

    if (rename(tmp_path, journal_path) != 0) {
        unlink(tmp_path);
        return MIGRATION_JOURNAL_ERR_IO;
    }

    fsync_parent_dir(journal_path);
    return MIGRATION_JOURNAL_ERR_OK;
}

int migration_journal_read(const char *journal_path, MigrationJournal *journal_out) {
    if (journal_path == NULL || journal_out == NULL) {
        return MIGRATION_JOURNAL_ERR_NULL_PARAM;
    }

    int fd = open(journal_path, O_RDONLY);
    if (fd == -1) {
        return MIGRATION_JOURNAL_ERR_NOT_FOUND;
    }

    MigrationJournal j;
    ssize_t n = read(fd, &j, sizeof(j));
    close(fd);

    if (n != (ssize_t)sizeof(j)) {
        return MIGRATION_JOURNAL_ERR_CORRUPT;
    }

    if (memcmp(j.magic, MIGRATION_JOURNAL_MAGIC, MIGRATION_JOURNAL_MAGIC_LEN) != 0) {
        return MIGRATION_JOURNAL_ERR_CORRUPT;
    }

    if (j.version != MIGRATION_JOURNAL_VERSION) {
        return MIGRATION_JOURNAL_ERR_CORRUPT;
    }

    size_t payload_len = offsetof(MigrationJournal, crc32);
    uint32_t expected_crc = calc_crc32((const uint8_t *)&j, payload_len);
    if (j.crc32 != expected_crc) {
        return MIGRATION_JOURNAL_ERR_CORRUPT;
    }

    *journal_out = j;
    return MIGRATION_JOURNAL_ERR_OK;
}

int migration_journal_remove(const char *journal_path) {
    if (journal_path == NULL) {
        return MIGRATION_JOURNAL_ERR_NULL_PARAM;
    }
    unlink(journal_path);
    fsync_parent_dir(journal_path);
    return MIGRATION_JOURNAL_ERR_OK;
}
