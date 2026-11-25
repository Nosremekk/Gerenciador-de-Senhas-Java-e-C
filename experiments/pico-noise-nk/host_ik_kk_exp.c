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

#define FRAME_MAGIC      "PICOV02M"
#define FRAME_VER        "01"
#define MAX_FRAME_LEN    512U
#define MAX_PAYLOAD      220U
#define PROLOGUE_STR     "PICOV02M_MUTUAL_V1"

static int hex_to_bytes(const char *hex, uint8_t *out, size_t expected_len) {
    size_t bin_len = 0;
    if (sodium_hex2bin(out, expected_len, hex, strlen(hex), NULL, &bin_len, NULL) != 0) return -1;
    return (bin_len == expected_len) ? 0 : -1;
}

static int send_frame(int fd, const char *type, const uint8_t *payload, size_t len) {
    if (len > MAX_PAYLOAD) return -1;
    char hex_buf[MAX_PAYLOAD * 2 + 1];
    if (len > 0) sodium_bin2hex(hex_buf, sizeof(hex_buf), payload, len);
    else hex_buf[0] = '\0';

    char frame[MAX_FRAME_LEN + 2];
    int n = snprintf(frame, sizeof(frame), "%s:%s:%s:%04zx:%s\n",
                     FRAME_MAGIC, FRAME_VER, type, len, hex_buf);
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

static int recv_frame(int fd, int timeout_ms, char *type_out, size_t type_cap,
                      uint8_t *payload_out, size_t payload_cap, size_t *len_out) {
    char line[MAX_FRAME_LEN + 2];
    size_t pos = 0;
    while (1) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr < 0) { if (errno == EINTR) continue; return -1; }
        if (pr == 0) return -2;
        if (pfd.revents & (POLLERR | POLLNVAL)) return -1;
        if (pfd.revents & POLLIN) {
            char ch;
            ssize_t r = read(fd, &ch, 1);
            if (r == 0) return -1;
            if (r < 0) { if (errno == EINTR) continue; return -1; }
            if (ch == '\n') break;
            if (ch == '\0' || pos >= MAX_FRAME_LEN) return -3;
            line[pos++] = ch;
        } else if (pfd.revents & POLLHUP) {
            return -1;
        }
    }
    line[pos] = '\0';
    if (pos > 0 && line[pos - 1] == '\r') line[--pos] = '\0';

    char *p1 = strchr(line, ':'); if (!p1) return -3; *p1++ = '\0';
    char *p2 = strchr(p1, ':');   if (!p2) return -3; *p2++ = '\0';
    char *p3 = strchr(p2, ':');   if (!p3) return -3; *p3++ = '\0';
    char *p4 = strchr(p3, ':');   if (!p4) return -3; *p4++ = '\0';

    if (strcmp(line, FRAME_MAGIC) != 0 || strcmp(p1, FRAME_VER) != 0) return -3;
    if (strlen(p2) >= type_cap) return -3;
    strcpy(type_out, p2);

    unsigned long declared_len = 0;
    if (strlen(p3) != 4 || sscanf(p3, "%lx", &declared_len) != 1) return -3;
    if (declared_len > payload_cap || strlen(p4) != declared_len * 2) return -3;

    size_t actual = 0;
    if (declared_len > 0 && sodium_hex2bin(payload_out, payload_cap, p4, strlen(p4), NULL, &actual, NULL) != 0) return -3;
    if (actual != declared_len) return -3;
    *len_out = actual;
    sodium_memzero(line, sizeof(line));
    return 0;
}

static int open_pty(const char *path) {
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

static int run_ik_responder_stdio(const uint8_t dev_s_priv[32], const uint8_t allowed_host_pub[32], const uint8_t synth_khw[32]) {
    NoiseHandshakeState *hs = NULL;
    if (noise_handshakestate_new_by_name(&hs, "Noise_IK_25519_ChaChaPoly_SHA256", NOISE_ROLE_RESPONDER) != NOISE_ERROR_NONE) {
        return 2;
    }
    noise_handshakestate_set_prologue(hs, PROLOGUE_STR, strlen(PROLOGUE_STR));
    NoiseDHState *s_dh = noise_handshakestate_get_local_keypair_dh(hs);
    noise_dhstate_set_keypair_private(s_dh, dev_s_priv, 32);
    if (noise_handshakestate_start(hs) != NOISE_ERROR_NONE) {
        noise_handshakestate_free(hs);
        return 2;
    }

    char rtype[16];
    uint8_t rpay[MAX_PAYLOAD];
    size_t rlen = 0;
    if (recv_frame(STDIN_FILENO, 3000, rtype, sizeof(rtype), rpay, sizeof(rpay), &rlen) != 0 ||
        strcmp(rtype, "MSG1") != 0) {
        noise_handshakestate_free(hs);
        return 4;
    }

    NoiseBuffer mbuf, pbuf;
    uint8_t hs_payload[MAX_PAYLOAD];
    noise_buffer_set_input(mbuf, rpay, rlen);
    noise_buffer_set_output(pbuf, hs_payload, sizeof(hs_payload));
    if (noise_handshakestate_read_message(hs, &mbuf, &pbuf) != NOISE_ERROR_NONE) {
        noise_handshakestate_free(hs);
        return 5;
    }

    NoiseDHState *rs_dh = noise_handshakestate_get_remote_public_key_dh(hs);
    uint8_t presented_pub[32];
    if (!rs_dh || noise_dhstate_get_public_key(rs_dh, presented_pub, 32) != NOISE_ERROR_NONE ||
        sodium_memcmp(presented_pub, allowed_host_pub, 32) != 0) {
        send_frame(STDOUT_FILENO, "ERR", (const uint8_t *)"UNAUTH_HOST", 11);
        noise_handshakestate_free(hs);
        return 6;
    }

    uint8_t msg2[MAX_PAYLOAD];
    noise_buffer_set_output(mbuf, msg2, sizeof(msg2));
    if (noise_handshakestate_write_message(hs, &mbuf, NULL) != NOISE_ERROR_NONE ||
        send_frame(STDOUT_FILENO, "MSG2", mbuf.data, mbuf.size) != 0) {
        noise_handshakestate_free(hs);
        return 7;
    }

    NoiseCipherState *send_c = NULL, *recv_c = NULL;
    if (noise_handshakestate_split(hs, &send_c, &recv_c) != NOISE_ERROR_NONE) {
        noise_handshakestate_free(hs);
        return 8;
    }
    noise_handshakestate_free(hs);

    if (recv_frame(STDIN_FILENO, 3000, rtype, sizeof(rtype), rpay, sizeof(rpay), &rlen) != 0 ||
        strcmp(rtype, "TR_REQ") != 0) {
        noise_cipherstate_free(send_c);
        noise_cipherstate_free(recv_c);
        return 9;
    }
    noise_buffer_set_inout(mbuf, rpay, rlen, sizeof(rpay));
    if (noise_cipherstate_decrypt(recv_c, &mbuf) != NOISE_ERROR_NONE ||
        mbuf.size != 7 || memcmp(mbuf.data, "GET_KHW", 7) != 0) {
        noise_cipherstate_free(send_c);
        noise_cipherstate_free(recv_c);
        return 10;
    }

    uint8_t resp_buf[64];
    memcpy(resp_buf, synth_khw, 32);
    noise_buffer_set_inout(mbuf, resp_buf, 32, sizeof(resp_buf));
    if (noise_cipherstate_encrypt(send_c, &mbuf) != NOISE_ERROR_NONE ||
        send_frame(STDOUT_FILENO, "TR_RESP", mbuf.data, mbuf.size) != 0) {
        sodium_memzero(resp_buf, sizeof(resp_buf));
        noise_cipherstate_free(send_c);
        noise_cipherstate_free(recv_c);
        return 11;
    }
    sodium_memzero(resp_buf, sizeof(resp_buf));
    noise_cipherstate_free(send_c);
    noise_cipherstate_free(recv_c);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 5 && strcmp(argv[1], "--responder-ik-stdio") == 0) {
        if (sodium_init() < 0 || noise_init() != NOISE_ERROR_NONE) return 1;
        uint8_t dev_priv[32], host_pub[32], khw[32];
        if (hex_to_bytes(argv[2], dev_priv, 32) != 0 ||
            hex_to_bytes(argv[3], host_pub, 32) != 0 ||
            hex_to_bytes(argv[4], khw, 32) != 0) return 1;
        int rc = run_ik_responder_stdio(dev_priv, host_pub, khw);
        sodium_memzero(dev_priv, sizeof(dev_priv));
        sodium_memzero(khw, sizeof(khw));
        return rc;
    }
    if (argc < 6) {
        fprintf(stderr, "Uso: %s <IK|KK> <pty> <host_s_priv_hex> <dev_s_pub_hex> <timeout_ms>\n", argv[0]);
        return 1;
    }
    if (sodium_init() < 0 || noise_init() != NOISE_ERROR_NONE) return 1;

    const char *pattern = argv[1];
    const char *proto_name = NULL;
    if (strcmp(pattern, "IK") == 0) proto_name = "Noise_IK_25519_ChaChaPoly_SHA256";
    else if (strcmp(pattern, "KK") == 0) proto_name = "Noise_KK_25519_ChaChaPoly_SHA256";
    else return 1;

    uint8_t s_priv[32], rs_pub[32];
    if (hex_to_bytes(argv[3], s_priv, 32) != 0 || hex_to_bytes(argv[4], rs_pub, 32) != 0) return 1;
    int timeout_ms = atoi(argv[5]);

    int fd = open_pty(argv[2]);
    if (fd < 0) return 1;

    NoiseHandshakeState *hs = NULL;
    if (noise_handshakestate_new_by_name(&hs, proto_name, NOISE_ROLE_INITIATOR) != NOISE_ERROR_NONE) {
        close(fd);
        return 2;
    }
    noise_handshakestate_set_prologue(hs, PROLOGUE_STR, strlen(PROLOGUE_STR));
    NoiseDHState *s_dh = noise_handshakestate_get_local_keypair_dh(hs);
    noise_dhstate_set_keypair_private(s_dh, s_priv, 32);
    sodium_memzero(s_priv, sizeof(s_priv));

    NoiseDHState *rs_dh = noise_handshakestate_get_remote_public_key_dh(hs);
    noise_dhstate_set_public_key(rs_dh, rs_pub, 32);

    if (noise_handshakestate_start(hs) != NOISE_ERROR_NONE) {
        noise_handshakestate_free(hs);
        close(fd);
        return 2;
    }

    uint8_t msg[MAX_PAYLOAD];
    NoiseBuffer mbuf;
    noise_buffer_set_output(mbuf, msg, sizeof(msg));
    if (noise_handshakestate_write_message(hs, &mbuf, NULL) != NOISE_ERROR_NONE ||
        send_frame(fd, "MSG1", mbuf.data, mbuf.size) != 0) {
        noise_handshakestate_free(hs);
        close(fd);
        return 3;
    }

    char rtype[16];
    uint8_t rpay[MAX_PAYLOAD];
    size_t rlen = 0;
    int rc = recv_frame(fd, timeout_ms, rtype, sizeof(rtype), rpay, sizeof(rpay), &rlen);
    if (rc != 0) {
        noise_handshakestate_free(hs);
        close(fd);
        return (rc == -2) ? 5 : 6;
    }
    if (strcmp(rtype, "ERR") == 0) {
        fprintf(stderr, "DEVICE_ERR\n");
        noise_handshakestate_free(hs);
        close(fd);
        return 7;
    }
    if (strcmp(rtype, "MSG2") != 0) {
        noise_handshakestate_free(hs);
        close(fd);
        return 8;
    }

    NoiseBuffer pbuf;
    uint8_t hs_payload[MAX_PAYLOAD];
    noise_buffer_set_input(mbuf, rpay, rlen);
    noise_buffer_set_output(pbuf, hs_payload, sizeof(hs_payload));
    if (noise_handshakestate_read_message(hs, &mbuf, &pbuf) != NOISE_ERROR_NONE ||
        noise_handshakestate_get_action(hs) != NOISE_ACTION_SPLIT) {
        noise_handshakestate_free(hs);
        close(fd);
        return 9;
    }

    NoiseCipherState *send_c = NULL, *recv_c = NULL;
    if (noise_handshakestate_split(hs, &send_c, &recv_c) != NOISE_ERROR_NONE) {
        noise_handshakestate_free(hs);
        close(fd);
        return 9;
    }
    noise_handshakestate_free(hs);

    uint8_t req_buf[64];
    memcpy(req_buf, "GET_KHW", 7);
    noise_buffer_set_inout(mbuf, req_buf, 7, sizeof(req_buf));
    if (noise_cipherstate_encrypt(send_c, &mbuf) != NOISE_ERROR_NONE ||
        send_frame(fd, "TR_REQ", mbuf.data, mbuf.size) != 0) {
        noise_cipherstate_free(send_c);
        noise_cipherstate_free(recv_c);
        close(fd);
        return 10;
    }

    rc = recv_frame(fd, timeout_ms, rtype, sizeof(rtype), rpay, sizeof(rpay), &rlen);
    if (rc != 0 || strcmp(rtype, "TR_RESP") != 0) {
        noise_cipherstate_free(send_c);
        noise_cipherstate_free(recv_c);
        close(fd);
        return (rc == -2) ? 5 : 11;
    }

    noise_buffer_set_inout(mbuf, rpay, rlen, sizeof(rpay));
    int dec_err = noise_cipherstate_decrypt(recv_c, &mbuf);
    noise_cipherstate_free(send_c);
    noise_cipherstate_free(recv_c);
    close(fd);
    if (dec_err != NOISE_ERROR_NONE || mbuf.size != 32) {
        sodium_memzero(rpay, sizeof(rpay));
        return 12;
    }

    char out_hex[65];
    sodium_bin2hex(out_hex, sizeof(out_hex), mbuf.data, 32);
    printf("OK_KHW:%s\n", out_hex);
    sodium_memzero(out_hex, sizeof(out_hex));
    sodium_memzero(rpay, sizeof(rpay));
    return 0;
}
