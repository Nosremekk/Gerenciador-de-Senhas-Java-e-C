#define _POSIX_C_SOURCE 200809L
#include "pico_c_transport.h"
#include "pico_c_mem.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

void pico_c_transport_init(pico_c_transport_t *t) {
    if (!t) return;
    memset(t, 0, sizeof(*t));
    t->fd = -1;
    t->is_open = false;
    t->default_timeout_ms = PICO_C_DEFAULT_IO_MS;
}

pico_c_err_t pico_c_transport_open(pico_c_transport_t *t, const char *path, uint32_t timeout_ms) {
    if (!t || !path || path[0] == '\0') return PICO_C_ERR_BAD_PARAM;
    pico_c_transport_close(t);

    int fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) {
        if (errno == EBUSY || errno == EACCES) return PICO_C_ERR_BUSY;
        return PICO_C_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode)) {
        close(fd);
        return PICO_C_ERR_BAD_PARAM;
    }

    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        if (errno == EWOULDBLOCK || errno == EAGAIN) {
            close(fd);
            return PICO_C_ERR_BUSY;
        }
        /* Alguns PTYs/drivers podem não suportar flock; só falha em EWOULDBLOCK */
    }

    if (isatty(fd)) {
        struct termios tty;
        if (tcgetattr(fd, &tty) != 0) {
            close(fd);
            return PICO_C_ERR_IO;
        }
        tty.c_iflag = 0;
        tty.c_oflag = 0;
        tty.c_cflag = CS8 | CREAD | CLOCAL;
        tty.c_lflag = 0;
        tty.c_cc[VMIN] = 0;
        tty.c_cc[VTIME] = 0;
        cfsetispeed(&tty, B115200);
        cfsetospeed(&tty, B115200);
        if (tcsetattr(fd, TCSANOW, &tty) != 0) {
            close(fd);
            return PICO_C_ERR_IO;
        }
        tcflush(fd, TCIOFLUSH);
    }

    t->fd = fd;
    t->is_open = true;
    t->default_timeout_ms = (timeout_ms > 0u) ? timeout_ms : PICO_C_DEFAULT_IO_MS;
    t->rx_len = 0u;
    pico_c_memzero(t->rx_buf, sizeof(t->rx_buf));
    return PICO_C_OK;
}

void pico_c_transport_close(pico_c_transport_t *t) {
    if (!t) return;
    if (t->fd >= 0) {
        flock(t->fd, LOCK_UN);
        close(t->fd);
        t->fd = -1;
    }
    t->is_open = false;
    t->rx_len = 0u;
    pico_c_memzero(t->rx_buf, sizeof(t->rx_buf));
}

static uint32_t remaining_ms(uint64_t deadline_us) {
    uint64_t now = pico_c_now_us();
    if (now >= deadline_us) return 0u;
    uint64_t diff_ms = (deadline_us - now) / 1000ULL;
    if (diff_ms == 0ULL) return 1u;
    return (diff_ms > 0x7FFFFFFFULL) ? 0x7FFFFFFFu : (uint32_t)diff_ms;
}

pico_c_err_t pico_c_transport_write_all(pico_c_transport_t *t, const uint8_t *data, size_t len, uint32_t timeout_ms) {
    if (!t || !t->is_open || t->fd < 0 || (!data && len > 0u)) return PICO_C_ERR_BAD_PARAM;
    uint32_t tmo = (timeout_ms > 0u) ? timeout_ms : t->default_timeout_ms;
    uint64_t deadline = pico_c_now_us() + (uint64_t)tmo * 1000ULL;

    size_t sent = 0u;
    while (sent < len) {
        ssize_t w = write(t->fd, data + sent, len - sent);
        if (w > 0) {
            sent += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            if (errno == EPIPE || errno == EIO || errno == ENXIO || errno == EBADF) {
                return PICO_C_ERR_DISCONNECTED;
            }
            return PICO_C_ERR_IO;
        }
        uint32_t rem = remaining_ms(deadline);
        if (rem == 0u) return PICO_C_ERR_TIMEOUT;

        struct pollfd pfd = { .fd = t->fd, .events = POLLOUT, .revents = 0 };
        int pr = poll(&pfd, 1, (int)rem);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return PICO_C_ERR_IO;
        }
        if (pr == 0) return PICO_C_ERR_TIMEOUT;
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return PICO_C_ERR_DISCONNECTED;
    }
    return PICO_C_OK;
}

pico_c_err_t pico_c_transport_read_line(pico_c_transport_t *t, char *out_line, size_t cap, uint32_t timeout_ms) {
    if (!t || !t->is_open || t->fd < 0 || !out_line || cap < 4u) return PICO_C_ERR_BAD_PARAM;
    uint32_t tmo = (timeout_ms > 0u) ? timeout_ms : t->default_timeout_ms;
    uint64_t deadline = pico_c_now_us() + (uint64_t)tmo * 1000ULL;

    for (;;) {
        /* Verifica se já existe linha completa no buffer */
        void *nl = memchr(t->rx_buf, '\n', t->rx_len);
        if (nl != NULL) {
            size_t line_len = (size_t)((const char *)nl - t->rx_buf);
            if (line_len == 0u || (line_len == 1u && t->rx_buf[0] == '\r')) {
                /* Linha vazia: descarta e continua */
                size_t drop = line_len + 1u;
                memmove(t->rx_buf, t->rx_buf + drop, t->rx_len - drop);
                t->rx_len -= drop;
                continue;
            }
            if (line_len >= cap) {
                t->rx_len = 0u;
                pico_c_memzero(t->rx_buf, sizeof(t->rx_buf));
                return PICO_C_ERR_FRAMING;
            }
            memcpy(out_line, t->rx_buf, line_len);
            out_line[line_len] = '\0';
            while (line_len > 0u && out_line[line_len - 1u] == '\r') {
                out_line[--line_len] = '\0';
            }
            size_t drop = (size_t)((const char *)nl - t->rx_buf) + 1u;
            memmove(t->rx_buf, t->rx_buf + drop, t->rx_len - drop);
            t->rx_len -= drop;
            if (line_len == 0u) continue;
            return PICO_C_OK;
        }

        if (t->rx_len >= sizeof(t->rx_buf) - 1u) {
            t->rx_len = 0u;
            pico_c_memzero(t->rx_buf, sizeof(t->rx_buf));
            return PICO_C_ERR_FRAMING;
        }

        uint32_t rem = remaining_ms(deadline);
        if (rem == 0u) return PICO_C_ERR_TIMEOUT;

        struct pollfd pfd = { .fd = t->fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, (int)rem);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return PICO_C_ERR_IO;
        }
        if (pr == 0) return PICO_C_ERR_TIMEOUT;

        if (pfd.revents & POLLIN) {
            ssize_t r = read(t->fd, t->rx_buf + t->rx_len, sizeof(t->rx_buf) - 1u - t->rx_len);
            if (r > 0) {
                t->rx_len += (size_t)r;
                continue;
            }
            if (r == 0) return PICO_C_ERR_DISCONNECTED;
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return PICO_C_ERR_DISCONNECTED;
        }
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            return PICO_C_ERR_DISCONNECTED;
        }
    }
}
