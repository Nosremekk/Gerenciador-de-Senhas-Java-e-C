# Gerenciador de Senhas em C

Um gerenciador de credenciais de linha de comando desenvolvido em C, com foco em modularização, gerenciamento manual de memória, persistência de dados e segurança utilizando a biblioteca [libsodium](https://doc.libsodium.org/) e autenticação em dois fatores física (2FA/HSM) via microcontrolador Raspberry Pi Pico W.

O projeto armazena credenciais localmente com criptografia autenticada, combinando a derivação da senha mestra com um desafio de hardware para garantir confidencialidade máxima.

> Projeto desenvolvido com fins educacionais e de estudo de programação em C, sistemas Linux/POSIX, gerenciamento de memória, persistência de dados e conceitos de segurança aplicada.

## Funcionalidades

### Autenticação & 2FA Físico (Raspberry Pi Pico W)

- Criação de senha mestra na primeira execução.
- Verificação da senha mestra utilizando Argon2id através da libsodium.
- **Autenticação de dois fatores por hardware (2FA/HSM)**: a chave criptográfica final combina a chave intermediária derivada por software com a resposta de desafio fornecida por um Raspberry Pi Pico W via comunicação serial:
  1. Uma chave intermediária é derivada da senha mestra com **Argon2id** (`crypto_pwhash`).
  2. O programa envia o salt via serial para o **Raspberry Pi Pico W**, que processa um HMAC e devolve uma assinatura de 32 bytes.
  3. A chave de criptografia final de 256 bits é gerada pelo **XOR** entre a chave derivada em software e o segredo retornado pelo hardware:
     $$\text{Chave Final} = \text{Argon2id}(\text{Senha Mestra}, \text{Salt}) \oplus \text{Resposta do Pico W}$$
- Porta serial configurável por variável de ambiente (`PICO_SERIAL_PORT`), com padrão em `/dev/ttyACM0`.
- Ocultação dos caracteres digitados no terminal utilizando `termios`.
- Limpeza de buffers sensíveis utilizando `sodium_memzero`.
- Bloqueio automático de sessão por inatividade (300 segundos).

### Persistência Atômica e Permissões

- Os dados são isolados no diretório `~/.gerenciador_senhas/` com permissão estrita `0700` e arquivos restritos a `0600` (POSIX).
- Gravação segura utilizando escrita em ficheiro temporário (`.tmp`), sincronização com `fflush()` e substituição atômica através de `rename()`, prevenindo corrupção em caso de interrupção repentina de energia.

### Gerenciamento de Credenciais

- Adicionar credenciais.
- Listar registros cadastrados.
- Selecionar registros por ID.
- Modificar registros existentes.
- Remover registros (com limpeza de memória dos dados deletados).
- Buscar por ID.
- Buscar parcialmente por serviço.
- Buscar parcialmente por usuário.
- Busca sem diferenciação entre letras maiúsculas e minúsculas (`case-insensitive`).
- Reutilização inteligente de IDs removidos.

Cada registro contém:

```text
ID
Serviço
Usuário
Senha
```

O banco de dados utiliza uma estrutura dinâmica armazenada na heap e aumenta sua capacidade conforme necessário através de `realloc`, com sanitização completa de memória residual.

## Criptografia

As senhas armazenadas em disco são protegidas utilizando a biblioteca libsodium.

O projeto utiliza:

```text
crypto_secretbox_easy
```

com o algoritmo:

```text
XSalsa20-Poly1305
```

A operação fornece confidencialidade e integridade autenticada dos dados criptografados.

A chave utilizada para a criptografia é derivada da senha mestra utilizando:

```text
Argon2id
```

através de:

```text
crypto_pwhash
```

O salt utilizado na derivação da chave é gerado aleatoriamente e armazenado separadamente (`salt.bin`). Toda gravação de banco, hash e salt utiliza escrita atômica via arquivos temporários e `rename()` para prevenir corrupção em caso de interrupção inesperada.

## Modo Headless / Interface CLI (Integração GUI)

Além do menu interativo no terminal, a aplicação suporta operação em modo headless/máquina, ideal para integração com frontends gráficos (como interfaces em JavaFX, Electron ou scripts automatizados):

| Comando | Descrição | Entrada |
| :--- | :--- | :--- |
| `./gerenciador_senhas --auth` | Valida credenciais mestras e hardware | Senha mestra via `stdin` |
| `./gerenciador_senhas --list` | Retorna credenciais no formato `id\|servico\|user\|senha` | Senha mestra via `stdin` |
| `./gerenciador_senhas --add <servico> <usuario> <senha>` | Adiciona novo registro | Senha mestra via `stdin` |
| `./gerenciador_senhas --delete <id>` | Remove credencial pelo ID | Senha mestra via `stdin` |
| `./gerenciador_senhas --edit <id> <servico> <user> <senha>` | Modifica credencial existente | Senha mestra via `stdin` |
| `./gerenciador_senhas --audit` | Retorna métricas no formato `AUDIT\|total\|fracas\|medias\|fortes\|muito_fortes\|repetidas` | Senha mestra via `stdin` |
| `./gerenciador_senhas --export-csv <caminho>` | Exporta cofre descriptografado em formato CSV | Senha mestra via `stdin` |
| `./gerenciador_senhas --backup <pasta>` | Cria cópia de segurança dos dados cifrados | Senha mestra via `stdin` |
| `./gerenciador_senhas --change-master` | Altera a senha mestra e re-encripta o banco | Senha antiga (linha 1) e nova senha (linha 2) via `stdin` |

## Gerador de Senhas

O programa possui um gerador de senhas aleatórias utilizando:

```text
randombytes_uniform
```

da libsodium.

As senhas podem possuir entre 8 e 64 caracteres e incluem:

- Letras minúsculas.
- Letras maiúsculas.
- Números.
- Caracteres especiais.

## Auditoria de Senhas

O projeto possui um módulo de auditoria capaz de analisar as senhas armazenadas.

A análise considera fatores como:

- Comprimento da senha.
- Variedade de classes de caracteres (maiúsculas, minúsculas, dígitos e símbolos).
- Estimativa e pontuação de força (`FRACA`, `MEDIA`, `FORTE`, `MUITO FORTE`).
- Detecção de reutilização de senhas entre serviços diferentes.

## Clipboard

As senhas podem ser copiadas diretamente para a área de transferência.

O programa possui suporte para:

```text
wl-copy
```

em ambientes Wayland e:

```text
xclip
```

em ambientes X11.

Após a cópia, um processo desacoplado em segundo plano (*double-fork* sem criação de processos zumbis) limpa automaticamente a área de transferência após 30 segundos.

## Bloqueio Automático

O programa possui bloqueio automático por inatividade.

O menu principal utiliza:

```text
select()
```

para aguardar a entrada do usuário no descritor de arquivo do terminal.

Após um período de inatividade (padrão de 300 segundos):

1. A sessão é bloqueada.
2. Dados sensíveis e a chave mestra são descarregados e zerados da memória RAM.
3. O usuário precisa se autenticar novamente com senha e token físico.
4. O banco de dados é recarregado com segurança após a reautenticação.

## Backup e Exportação

### Backup Criptografado

O programa permite criar backups dos arquivos de configuração e do cofre criptografado (`senhas.dat`, `senha_mestra.txt`, `salt.bin`).

### Exportação CSV (RFC 4180)

Também é possível exportar as credenciais para um arquivo CSV legível e compatível com ferramentas externas. As aspas e delimitadores são devidamente tratados segundo a RFC 4180.

Como essa operação gera um arquivo sem a proteção criptográfica do cofre, a exportação exige confirmação obrigatória da senha mestra.

> O arquivo CSV contém informações sensíveis e deve ser protegido ou removido com segurança após o uso.

## Estrutura do Projeto

```text
.
├── main.c
├── autenticacao.c
├── autenticacao.h
├── hardware.c
├── hardware.h
├── arquivo.c
├── arquivo.h
├── registro.c
├── registro.h
├── operacoes.c
├── operacoes.h
├── auditoria.c
├── auditoria.h
├── util.c
├── util.h
├── Makefile
├── README.md
└── LICENSE
```

### `main.c`

Ponto de entrada da aplicação. Responsável por inicializar a libsodium, despachar execuções em modo headless ou conduzir o loop interativo do menu principal com controle de inatividade e bloqueio.

### `autenticacao.c` e `autenticacao.h`

Responsável pelo ciclo de vida da autenticação e das chaves. Controla a validação por hash Argon2id, derivação de chave combinada com hardware, proteção atômica dos arquivos de salt/hash e processo de troca de senha mestra.

### `hardware.c` e `hardware.h`

Implementa a comunicação serial POSIX (`termios`, raw mode, baudrate 115200) com a chave física Raspberry Pi Pico W. Envia o desafio criptográfico e recebe a resposta do token para compor a chave final.

### `arquivo.c` e `arquivo.h`

Responsável pela persistência e criptografia. Implementa leitura, serialização, deserialização, cifragem XSalsa20-Poly1305, escrita atômica com arquivos temporários, exportação CSV e backup de dados.

### `registro.c` e `registro.h`

Gerencia a estrutura de dados dinâmica do banco de dados na heap, cuidando da alocação via `realloc`, sanitização prévia de memória, busca e reciclagem de IDs.

### `operacoes.c` e `operacoes.h`

Contém os fluxos de trabalho do usuário no modo interativo (adicionar, listar, editar, excluir, buscar, exportar e gerar senhas).

### `auditoria.c` e `auditoria.h`

Responsável pela análise heurística de segurança das senhas cadastradas, classificando a complexidade e alertando sobre senhas duplicadas.

### `util.c` e `util.h`

Funções utilitárias de suporte: leitura oculta de senha no terminal (`termios`), gerador aleatório criptográfico, integração com clipboard (Wayland/X11), gerenciamento de processos de limpeza e leitura com timeout (`select`).

## Pré-requisitos

O projeto requer:

- GCC ou compilador compatível com C99/C11.
- Make.
- `pkg-config`.
- [libsodium](https://doc.libsodium.org/).
- Microcontrolador Raspberry Pi Pico W com o firmware gravado conectado via USB serial.

Para suporte à área de transferência:

- `wl-clipboard` em ambientes Wayland.
- `xclip` em ambientes X11.

## Permissões da Chave de Hardware

No Linux, o acesso a portas seriais como `/dev/ttyACM0` exige que o usuário pertença ao grupo `dialout` (ou `uucp` em algumas distribuições):

```bash
# Adicionar seu usuário ao grupo de portas seriais
sudo usermod -aG dialout $USER
```

Após executar o comando, encerre e reinicie a sessão de login para aplicar a permissão.

Caso seu dispositivo seja reconhecido em outra porta, defina a variável `PICO_SERIAL_PORT`:

```bash
export PICO_SERIAL_PORT=/dev/ttyACM1
```

## Instalação das Dependências

### Fedora

```bash
sudo dnf install gcc make pkgconf-pkg-config libsodium-devel wl-clipboard xclip
```

### Ubuntu / Debian

```bash
sudo apt update
sudo apt install build-essential make pkg-config libsodium-dev wl-clipboard xclip
```

## Compilação e Execução

Clone o repositório:

```bash
git clone https://github.com/Nosremekk/Gerenciador-de-senhas-em-C.git
cd Gerenciador-de-senhas-em-C
```

Compile com otimizações e flags de segurança (Stack Protector, Fortify Source):

```bash
make
```

Execute o gerenciador:

```bash
./gerenciador_senhas
```

## Outros Comandos

Limpar arquivos compilados:

```bash
make clean
```

Instalar localmente em `~/.local/bin`:

```bash
make install
```

Desinstalar:

```bash
make uninstall
```

## Tecnologias e Conceitos Utilizados

- C (C99 / C11)
- GCC com flags de hardening (`-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`)
- Make / Makefile
- libsodium (`crypto_secretbox`, `crypto_pwhash`, `randombytes_uniform`, `sodium_memzero`)
- Argon2id para derivação de chaves a partir de senhas
- XSalsa20-Poly1305 para cifragem autenticada
- Hardware Security Token / 2FA físico via microcontrolador (Raspberry Pi Pico W / RP2040)
- MicroPython / Serial CDC
- HMAC-SHA256
- Comunicação serial POSIX (`termios`, baud rate 115200, modo raw)
- Gerenciamento dinâmico de memória (`malloc`, `realloc`, `free`, `memset`)
- Prevenção de processos zumbis (*Double-fork* / *Daemonization*)
- Chamadas de sistema POSIX (`select`, `fork`, `setsid`, `termios`, `pipe`, `rename`)
- Persistência e Escrita Atômica (`rename`)
- Integração de Clipboard para Wayland (`wl-copy`) e X11 (`xclip`)
- Modo Headless para integração com interfaces gráficas externas
- Formato CSV em conformidade com a RFC 4180

## Limitações e Observações

Este projeto possui foco educacional e experimental.

Apesar de utilizar primitivas criptográficas modernas fornecidas pela libsodium e reforço de autenticação por hardware, gerenciadores de senhas são aplicações de segurança crítica. Para ambientes de produção sensíveis, auditorias de segurança independentes e revisões continuadas de código são essenciais.

## Licença

Distribuído sob a licença MIT. Consulte o arquivo [LICENSE](LICENSE) para mais informações.
