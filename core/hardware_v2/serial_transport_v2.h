#ifndef SERIAL_TRANSPORT_V2_H
#define SERIAL_TRANSPORT_V2_H

#include <stddef.h>
#include <stdint.h>

#define SERIAL_TRANSPORT_OK               0
#define SERIAL_TRANSPORT_ERR_OPEN        -1
#define SERIAL_TRANSPORT_ERR_CONFIG      -2
#define SERIAL_TRANSPORT_ERR_TIMEOUT     -3
#define SERIAL_TRANSPORT_ERR_DISCONNECT  -4
#define SERIAL_TRANSPORT_ERR_IO          -5
#define SERIAL_TRANSPORT_ERR_OVERFLOW    -6

/**
 * @brief Abre e configura a porta serial (ou PTY virtual) com baud 115200 8N1 no modo raw.
 *
 * @param port_path Caminho do dispositivo (ex.: "/dev/ttyACM0" ou "/dev/pts/X").
 * @param fd_out Ponteiro para armazenar o descritor de arquivo aberto.
 * @return SERIAL_TRANSPORT_OK em caso de sucesso, ou código de erro negativo.
 */
int serial_transport_open(const char *port_path, int *fd_out);

/**
 * @brief Fecha com segurança o descritor de arquivo da porta serial.
 */
void serial_transport_close(int fd);

/**
 * @brief Escreve uma mensagem completa na porta serial, tratando escritas parciais.
 */
int serial_transport_write(int fd, const char *data, size_t len, int timeout_ms);

/**
 * @brief Lê uma linha completa terminada em '\n' da porta serial com timeout rigoroso.
 * Trata leituras parciais e monitora eventos de desconexão (POLLHUP, POLLERR).
 */
int serial_transport_read_line(int fd, char *buf_out, size_t max_buf_len, int timeout_ms);

#endif /* SERIAL_TRANSPORT_V2_H */
