#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <termios.h>
#include <poll.h>
#include <errno.h>
#include <sodium.h>
#include <noise/protocol.h>

#define NK_PROTO_NAME      "Noise_NK_25519_ChaChaPoly_SHA256"
#define NK_FRAME_MAGIC     "PICOV02N"
#define NK_FRAME_VER       "01"
#define NK_MAX_FRAME_LEN   512U
#define NK_MAX_PAYLOAD     200U
#define NK_PROLOGUE        "PICOV02N_EXP_V1"

static int hex_to_bytes(const char *hex, uint8_t *out, size_t expected_len) {
    size_t bin_len = 0;
    if (sodium_hex2bin(out, expected_len, hex, strlen(hex), NULL, &bin_len, NULL) != 0) {
        return -1;
    }
    return (bin_len == expected_len) ? 0 : -1;
}

static int hex_to_bytes_var(const char *hex, uint8_t *out, size_t max_len, size_t *out_len) {
    return sodium_hex2bin(out, max_len, hex, strlen(hex), NULL, out_len, NULL);
}

static int send_frame(int fd, const char *type, const uint8_t *payload, size_t len) {
    if (len > NK_MAX_PAYLOAD) return -1;
    char hex_buf[NK_MAX_PAYLOAD * 2 + 1];
    if (len > 0) {
        sodium_bin2hex(hex_buf, sizeof(hex_buf), payload, len);
    } else {
        hex_buf[0] = '\0';
    }
    char frame[NK_MAX_FRAME_LEN + 2];
    int n = snprintf(frame, sizeof(frame), "%s:%s:%s:%04zx:%s\n",
                     NK_FRAME_MAGIC, NK_FRAME_VER, type, len, hex_buf);
    sodium_memzero(hex_buf, sizeof(hex_buf));
    if (n <= 0 || (size_t)n >= sizeof(frame)) return -1;

    size_t sent = 0;
    while (sent < (size_t)n) {
        ssize_t w = write(fd, frame + sent, (size_t)n - sent);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            sodium_memzero(frame, sizeof(frame));
            return -1;
        }
        sent += (size_t)w;
    }
    sodium_memzero(frame, sizeof(frame));
    return 0;
}

/* Returns: 0 OK, -1 EOF/IO, -2 TIMEOUT, -3 FRAMING/VERSION/LIMIT */
static int recv_frame(int fd, int timeout_ms, char *type_out, size_t type_cap,
                      uint8_t *payload_out, size_t payload_cap, size_t *len_out) {
    char line[NK_MAX_FRAME_LEN + 2];
    size_t pos = 0;
    while (1) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pr == 0) return -2;
        if (pfd.revents & (POLLERR | POLLNVAL)) return -1;
        if (pfd.revents & POLLIN) {
            char ch;
            ssize_t r = read(fd, &ch, 1);
            if (r == 0) return -1;
            if (r < 0) {
                if (errno == EINTR) continue;
                return -1;
            }
            if (ch == '\n') break;
            if (ch == '\0') return -3;
            if (pos >= NK_MAX_FRAME_LEN) return -3;
            line[pos++] = ch;
        } else if (pfd.revents & POLLHUP) {
            return -1;
        }
    }
    line[pos] = '\0';
    if (pos > 0 && line[pos - 1] == '\r') line[--pos] = '\0';

    char *p1 = strchr(line, ':');
    if (!p1) return -3;
    *p1++ = '\0';
    char *p2 = strchr(p1, ':');
    if (!p2) return -3;
    *p2++ = '\0';
    char *p3 = strchr(p2, ':');
    if (!p3) return -3;
    *p3++ = '\0';
    char *p4 = strchr(p3, ':');
    if (!p4) return -3;
    *p4++ = '\0';

    if (strcmp(line, NK_FRAME_MAGIC) != 0) return -3;
    if (strcmp(p1, NK_FRAME_VER) != 0) return -3;
    if (strlen(p2) >= type_cap) return -3;
    strcpy(type_out, p2);

    unsigned long declared_len = 0;
    if (strlen(p3) != 4 || sscanf(p3, "%lx", &declared_len) != 1) return -3;
    if (declared_len > payload_cap || strlen(p4) != declared_len * 2) return -3;

    size_t actual = 0;
    if (declared_len > 0 && hex_to_bytes_var(p4, payload_out, payload_cap, &actual) != 0) {
        return -3;
    }
    if (actual != declared_len) return -3;
    *len_out = actual;
    sodium_memzero(line, sizeof(line));
    return 0;
}

static int open_serial_or_pty(const char *path) {
    int fd = open(path, O_RDWR | O_NOCTTY);
    if (fd < 0) return -1;
    if (isatty(fd)) {
        struct termios tty;
        if (tcgetattr(fd, &tty) == 0) {
            cfmakeraw(&tty);
            tcsetattr(fd, TCSANOW, &tty);
        }
    }
    return fd;
}

static int run_initiator(int in_fd, int out_fd, const uint8_t rs_pub[32], int timeout_ms, int fail_rng) {
    if (fail_rng) {
        fprintf(stderr, "ERR_RNG_FAILURE\n");
        return 10;
    }

    NoiseHandshakeState *hs = NULL;
    NoiseCipherState *send_cipher = NULL;
    NoiseCipherState *recv_cipher = NULL;
    int err = noise_handshakestate_new_by_name(&hs, NK_PROTO_NAME, NOISE_ROLE_INITIATOR);
    if (err != NOISE_ERROR_NONE) return 2;

    err = noise_handshakestate_set_prologue(hs, NK_PROLOGUE, strlen(NK_PROLOGUE));
    if (err != NOISE_ERROR_NONE) { noise_handshakestate_free(hs); return 2; }

    NoiseDHState *rs = noise_handshakestate_get_remote_public_key_dh(hs);
    err = noise_dhstate_set_public_key(rs, rs_pub, 32);
    if (err != NOISE_ERROR_NONE) { noise_handshakestate_free(hs); return 2; }

    err = noise_handshakestate_start(hs);
    if (err != NOISE_ERROR_NONE) { noise_handshakestate_free(hs); return 2; }

    uint8_t msg[NK_MAX_PAYLOAD];
    NoiseBuffer mbuf;
    noise_buffer_set_output(mbuf, msg, sizeof(msg));
    err = noise_handshakestate_write_message(hs, &mbuf, NULL);
    if (err != NOISE_ERROR_NONE) { noise_handshakestate_free(hs); return 3; }

    if (send_frame(out_fd, "MSG1", mbuf.data, mbuf.size) != 0) {
        noise_handshakestate_free(hs);
        return 4;
    }

    char rtype[16];
    uint8_t rpay[NK_MAX_PAYLOAD];
    size_t rlen = 0;
    int rc = recv_frame(in_fd, timeout_ms, rtype, sizeof(rtype), rpay, sizeof(rpay), &rlen);
    if (rc != 0) {
        fprintf(stderr, "ERR_RECV_MSG2:%d\n", rc);
        noise_handshakestate_free(hs);
        return (rc == -2) ? 5 : ((rc == -3) ? 6 : 7);
    }
    if (strcmp(rtype, "MSG2") != 0) {
        fprintf(stderr, "ERR_BAD_TYPE:%s\n", rtype);
        noise_handshakestate_free(hs);
        return 8;
    }

    noise_buffer_set_input(mbuf, rpay, rlen);
    uint8_t hs_payload[NK_MAX_PAYLOAD];
    NoiseBuffer pbuf;
    noise_buffer_set_output(pbuf, hs_payload, sizeof(hs_payload));
    err = noise_handshakestate_read_message(hs, &mbuf, &pbuf);
    if (err != NOISE_ERROR_NONE) {
        fprintf(stderr, "ERR_HANDSHAKE_AUTH:%d\n", err);
        noise_handshakestate_free(hs);
        return 9;
    }

    if (noise_handshakestate_get_action(hs) != NOISE_ACTION_SPLIT) {
        noise_handshakestate_free(hs);
        return 9;
    }
    err = noise_handshakestate_split(hs, &send_cipher, &recv_cipher);
    noise_handshakestate_free(hs);
    hs = NULL;
    if (err != NOISE_ERROR_NONE) return 9;

    /* Transport phase: request synthetic K_hw AFTER split */
    uint8_t req_buf[64];
    memcpy(req_buf, "GET_KHW", 7);
    noise_buffer_set_inout(mbuf, req_buf, 7, sizeof(req_buf));
    err = noise_cipherstate_encrypt(send_cipher, &mbuf);
    if (err != NOISE_ERROR_NONE || send_frame(out_fd, "TR_REQ", mbuf.data, mbuf.size) != 0) {
        noise_cipherstate_free(send_cipher);
        noise_cipherstate_free(recv_cipher);
        return 11;
    }

    rc = recv_frame(in_fd, timeout_ms, rtype, sizeof(rtype), rpay, sizeof(rpay), &rlen);
    if (rc != 0 || strcmp(rtype, "TR_RESP") != 0) {
        fprintf(stderr, "ERR_TR_RESP:%d:%s\n", rc, rc == 0 ? rtype : "NONE");
        noise_cipherstate_free(send_cipher);
        noise_cipherstate_free(recv_cipher);
        return (rc == -2) ? 5 : 12;
    }

    noise_buffer_set_inout(mbuf, rpay, rlen, sizeof(rpay));
    err = noise_cipherstate_decrypt(recv_cipher, &mbuf);
    noise_cipherstate_free(send_cipher);
    noise_cipherstate_free(recv_cipher);
    if (err != NOISE_ERROR_NONE || mbuf.size != 32) {
        fprintf(stderr, "ERR_DECRYPT_KHW:%d:%zu\n", err, mbuf.size);
        sodium_memzero(rpay, sizeof(rpay));
        return 13;
    }

    char out_hex[65];
    sodium_bin2hex(out_hex, sizeof(out_hex), mbuf.data, 32);
    printf("OK_KHW:%s\n", out_hex);
    sodium_memzero(out_hex, sizeof(out_hex));
    sodium_memzero(rpay, sizeof(rpay));
    return 0;
}

static int run_responder_stdio(const uint8_t s_priv[32], const uint8_t synth_khw[32], int timeout_ms) {
    NoiseHandshakeState *hs = NULL;
    NoiseCipherState *send_cipher = NULL;
    NoiseCipherState *recv_cipher = NULL;
    int err = noise_handshakestate_new_by_name(&hs, NK_PROTO_NAME, NOISE_ROLE_RESPONDER);
    if (err != NOISE_ERROR_NONE) return 2;

    noise_handshakestate_set_prologue(hs, NK_PROLOGUE, strlen(NK_PROLOGUE));
    NoiseDHState *s = noise_handshakestate_get_local_keypair_dh(hs);
    noise_dhstate_set_keypair_private(s, s_priv, 32);
    noise_handshakestate_start(hs);

    char rtype[16];
    uint8_t rpay[NK_MAX_PAYLOAD];
    size_t rlen = 0;
    if (recv_frame(STDIN_FILENO, timeout_ms, rtype, sizeof(rtype), rpay, sizeof(rpay), &rlen) != 0 ||
        strcmp(rtype, "MSG1") != 0) {
        noise_handshakestate_free(hs);
        return 4;
    }

    NoiseBuffer mbuf, pbuf;
    uint8_t hs_payload[NK_MAX_PAYLOAD];
    noise_buffer_set_input(mbuf, rpay, rlen);
    noise_buffer_set_output(pbuf, hs_payload, sizeof(hs_payload));
    if (noise_handshakestate_read_message(hs, &mbuf, &pbuf) != NOISE_ERROR_NONE) {
        noise_handshakestate_free(hs);
        return 5;
    }

    uint8_t msg2[NK_MAX_PAYLOAD];
    noise_buffer_set_output(mbuf, msg2, sizeof(msg2));
    if (noise_handshakestate_write_message(hs, &mbuf, NULL) != NOISE_ERROR_NONE) {
        noise_handshakestate_free(hs);
        return 6;
    }
    if (send_frame(STDOUT_FILENO, "MSG2", mbuf.data, mbuf.size) != 0) {
        noise_handshakestate_free(hs);
        return 7;
    }

    if (noise_handshakestate_split(hs, &send_cipher, &recv_cipher) != NOISE_ERROR_NONE) {
        noise_handshakestate_free(hs);
        return 8;
    }
    noise_handshakestate_free(hs);

    if (recv_frame(STDIN_FILENO, timeout_ms, rtype, sizeof(rtype), rpay, sizeof(rpay), &rlen) != 0 ||
        strcmp(rtype, "TR_REQ") != 0) {
        noise_cipherstate_free(send_cipher);
        noise_cipherstate_free(recv_cipher);
        return 9;
    }
    noise_buffer_set_inout(mbuf, rpay, rlen, sizeof(rpay));
    if (noise_cipherstate_decrypt(recv_cipher, &mbuf) != NOISE_ERROR_NONE ||
        mbuf.size != 7 || memcmp(mbuf.data, "GET_KHW", 7) != 0) {
        noise_cipherstate_free(send_cipher);
        noise_cipherstate_free(recv_cipher);
        return 10;
    }

    uint8_t resp_buf[64];
    memcpy(resp_buf, synth_khw, 32);
    noise_buffer_set_inout(mbuf, resp_buf, 32, sizeof(resp_buf));
    if (noise_cipherstate_encrypt(send_cipher, &mbuf) != NOISE_ERROR_NONE) {
        noise_cipherstate_free(send_cipher);
        noise_cipherstate_free(recv_cipher);
        return 11;
    }
    int sres = send_frame(STDOUT_FILENO, "TR_RESP", mbuf.data, mbuf.size);
    sodium_memzero(resp_buf, sizeof(resp_buf));
    noise_cipherstate_free(send_cipher);
    noise_cipherstate_free(recv_cipher);
    return (sres == 0) ? 0 : 12;
}

int main(int argc, char **argv) {
    if (sodium_init() < 0 || noise_init() != NOISE_ERROR_NONE) return 1;

    if (argc >= 4 && strcmp(argv[1], "--responder-stdio") == 0) {
        uint8_t s_priv[32], khw[32];
        if (hex_to_bytes(argv[2], s_priv, 32) != 0 || hex_to_bytes(argv[3], khw, 32) != 0) return 1;
        int rc = run_responder_stdio(s_priv, khw, 3000);
        sodium_memzero(s_priv, sizeof(s_priv));
        sodium_memzero(khw, sizeof(khw));
        return rc;
    }

    if (argc >= 4 && strcmp(argv[1], "--initiator-pty") == 0) {
        uint8_t rs_pub[32];
        if (hex_to_bytes(argv[3], rs_pub, 32) != 0) return 1;
        int timeout_ms = (argc >= 5) ? atoi(argv[4]) : 2000;
        int fail_rng = (argc >= 6 && strcmp(argv[5], "--fail-rng") == 0);
        int fd = open_serial_or_pty(argv[2]);
        if (fd < 0) return 1;
        int rc = run_initiator(fd, fd, rs_pub, timeout_ms, fail_rng);
        close(fd);
        return rc;
    }

    fprintf(stderr, "Uso: %s --initiator-pty <pty> <rs_pub_hex> [timeout_ms] [--fail-rng]\n", argv[0]);
    return 1;
}
