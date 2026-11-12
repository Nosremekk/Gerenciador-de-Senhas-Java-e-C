#include "serial_transport_v2.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <termios.h>
#include <poll.h>
#include <errno.h>

int serial_transport_open(const char *port_path, int *fd_out) {
    if (port_path == NULL || fd_out == NULL) {
        return SERIAL_TRANSPORT_ERR_OPEN;
    }

    int fd = open(port_path, O_RDWR | O_NOCTTY | O_SYNC | O_NONBLOCK);
    if (fd < 0) {
        return SERIAL_TRANSPORT_ERR_OPEN;
    }

    /* Limpar flag O_NONBLOCK para operações subsequentes com poll() */
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    }

    /* Configurar termios caso seja um tty/dispositivo serial */
    if (isatty(fd)) {
        struct termios tty;
        if (tcgetattr(fd, &tty) == 0) {
            cfsetospeed(&tty, B115200);
            cfsetispeed(&tty, B115200);

            tty.c_cflag &= ~PARENB;
            tty.c_cflag &= ~CSTOPB;
            tty.c_cflag &= ~CSIZE;
            tty.c_cflag |= CS8;
            tty.c_cflag &= ~CRTSCTS;
            tty.c_cflag |= (CREAD | CLOCAL);

            tty.c_lflag &= ~(ICANON | ECHO | ECHOE | ISIG);
            tty.c_iflag &= ~(IXON | IXOFF | IXANY | IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL);
            tty.c_oflag &= ~OPOST;

            tty.c_cc[VTIME] = 0;
            tty.c_cc[VMIN] = 0;

            if (tcsetattr(fd, TCSANOW, &tty) != 0) {
                close(fd);
                return SERIAL_TRANSPORT_ERR_CONFIG;
            }
            tcflush(fd, TCIOFLUSH);
        }
    }

    *fd_out = fd;
    return SERIAL_TRANSPORT_OK;
}

void serial_transport_close(int fd) {
    if (fd >= 0) {
        tcflush(fd, TCIOFLUSH);
        close(fd);
    }
}

int serial_transport_write(int fd, const char *data, size_t len, int timeout_ms) {
    if (fd < 0 || data == NULL || len == 0) {
        return SERIAL_TRANSPORT_ERR_IO;
    }

    size_t total_written = 0;
    while (total_written < len) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;

        int ret = poll(&pfd, 1, timeout_ms);
        if (ret < 0) {
            if (errno == EINTR) continue;
            return SERIAL_TRANSPORT_ERR_IO;
        }
        if (ret == 0) {
            return SERIAL_TRANSPORT_ERR_TIMEOUT;
        }

        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            return SERIAL_TRANSPORT_ERR_DISCONNECT;
        }

        if (pfd.revents & POLLOUT) {
            ssize_t n = write(fd, data + total_written, len - total_written);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EPIPE || errno == ENODEV || errno == EIO) {
                    return SERIAL_TRANSPORT_ERR_DISCONNECT;
                }
                return SERIAL_TRANSPORT_ERR_IO;
            }
            total_written += (size_t)n;
        }
    }

    return SERIAL_TRANSPORT_OK;
}

int serial_transport_read_line(int fd, char *buf_out, size_t max_buf_len, int timeout_ms) {
    if (fd < 0 || buf_out == NULL || max_buf_len < 2) {
        return SERIAL_TRANSPORT_ERR_IO;
    }

    size_t pos = 0;
    while (pos < max_buf_len - 1) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int ret = poll(&pfd, 1, timeout_ms);
        if (ret < 0) {
            if (errno == EINTR) continue;
            return SERIAL_TRANSPORT_ERR_IO;
        }
        if (ret == 0) {
            return SERIAL_TRANSPORT_ERR_TIMEOUT;
        }

        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            return SERIAL_TRANSPORT_ERR_DISCONNECT;
        }

        if (pfd.revents & POLLIN) {
            char ch;
            ssize_t n = read(fd, &ch, 1);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == ENODEV || errno == EIO) {
                    return SERIAL_TRANSPORT_ERR_DISCONNECT;
                }
                return SERIAL_TRANSPORT_ERR_IO;
            }
            if (n == 0) {
                /* Fim de arquivo ou descritor fechado pelo peer */
                return SERIAL_TRANSPORT_ERR_DISCONNECT;
            }

            buf_out[pos++] = ch;
            if (ch == '\n') {
                break;
            }
        }
    }

    if (pos >= max_buf_len - 1 && buf_out[pos - 1] != '\n') {
        buf_out[pos] = '\0';
        return SERIAL_TRANSPORT_ERR_OVERFLOW;
    }

    buf_out[pos] = '\0';
    return SERIAL_TRANSPORT_OK;
}
