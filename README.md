# Cofre de Senhas — Monorepo

Sistema integrado de gerenciamento de credenciais de alta segurança com criptografia autenticada em C ([libsodium](https://doc.libsodium.org/)), interface gráfica moderna em **JavaFX** e autenticação física de dois fatores (**2FA / HSM**) baseada em microcontrolador **Raspberry Pi Pico W**.

---

## 🏛️ Estrutura do Monorepo

O repositório é organizado de forma modular:

```text
.
├── core/                  # Núcleo em C: criptografia, persistência e comunicação HSM
│   ├── Makefile           # Build nativo via GCC e libsodium
│   ├── main.c             # Ponto de entrada CLI interativo e headless
│   └── *.c / *.h          # Módulos de autenticação, cofre, auditoria e hardware
├── desktop/               # Frontend JavaFX moderno
│   ├── pom.xml            # Configuração Maven e geração de Fat JAR
│   ├── build_and_install.sh # Script de instalação legado ajustado
│   └── src/               # Código-fonte JavaFX, controladores e temas CSS
├── firmware/              # Firmware MicroPython para Raspberry Pi Pico W
│   └── pico-w/            # Implementação do token físico de hardware V1
├── docs/                  # Documentação técnica consolidada
│   ├── arquitetura.md     # Desenho de arquitetura e modelo criptográfico
│   ├── hardware-v2-architecture.md # Arquitetura futura do HSM V2
│   ├── transactional-rotation-spec.md # Especificação do WAL transacional
│   └── security-audit.md  # Relatório completo de auditoria e correções
├── tests/                 # Suítes de testes automatizados e injeção de falhas
├── scripts/               # Automação unificada do ecossistema
│   ├── build.sh           # Compilação completa (C + JavaFX)
│   ├── install.sh         # Instalação limpa em ~/.local (sem sudo)
│   └── run.sh             # Execução direta da aplicação
├── .gitignore             # Regras unificadas de exclusão
└── README.md              # Documentação principal
```

---

## 🔐 Arquitetura e Segurança

- **Derivação de Chaves (Argon2id + 2FA Físico):** A chave mestra nunca é armazenada em texto plano. A chave final de decifragem de 256 bits é obtida pela operação XOR entre o hash Argon2id (processado via software) e o HMAC retornado pelo Raspberry Pi Pico W conectado em `/dev/ttyACM0`:
  $$\text{Chave Final} = \text{Argon2id}(\text{Senha Mestra}, \text{Salt}) \oplus \text{Resposta do Pico W}$$
- **Criptografia em Repouso:** Utiliza `crypto_secretbox_easy` (XSalsa20-Poly1305) com verificação de integridade e escrita atômica via `rename()` em `~/.gerenciador_senhas/`.
- **Comunicação Segura (IPC):** A interface JavaFX comunica-se com o executável em C através de subprocessos (`ProcessBuilder`), injetando a senha mestra de forma segura diretamente no `stdin`.
- **Temas Dinâmicos:** Interface moderna com suporte em tempo real a Modo Escuro (*Catppuccin Mocha*) e Modo Claro (*Catppuccin Latte*).

---

## 🔑 Token de Hardware (Raspberry Pi Pico W)

O sistema integra o Raspberry Pi Pico W executando MicroPython como fator físico de segurança obrigatório:
- **Código do Firmware:** Localizado em [`firmware/pico-w/main.py`](firmware/pico-w/main.py).
- **Configuração Individual:** Chave provisionada individualmente via `device_config.py` (não versionada).
- **Instruções Detalhadas:** Consulte o guia em [`firmware/pico-w/README.md`](firmware/pico-w/README.md) para gravação do MicroPython, geração de segredos e comandos `mpremote`.

---

## 🐧 Instalação e Execução no Fedora Linux

### 1. Pré-requisitos do Sistema
No Fedora Linux, instale os compiladores, a biblioteca de segurança e o ambiente Java/Maven:

```bash
sudo dnf install -y gcc make pkg-config libsodium-devel java-21-openjdk-devel maven
```

> **Nota para uso da chave física:** Para permitir que a aplicação acerte a porta serial `/dev/ttyACM0` sem permissões de root, certifique-se de que seu usuário pertence ao grupo `dialout` ou `uucp`:
> ```bash
> sudo usermod -a -G dialout $USER
> ```
> *(Faça logout e login novamente para aplicar a alteração de grupo)*.

---

### 2. Compilação Completa

Para compilar tanto o núcleo em C quanto o pacote JavaFX (Fat JAR com todas as dependências embutidas):

```bash
./scripts/build.sh
```

Artefatos gerados:
- **Core:** `core/gerenciador_senhas` (binário nativo ELF)
- **Desktop:** `desktop/target/gerenciador-gui-1.0-SNAPSHOT.jar` (Fat JAR executável)

---

### 3. Instalação no Sistema (Espaço do Usuário)

O script de instalação copia o binário e os arquivos para os diretórios padrão do usuário (`~/.local`), sem necessidade de `sudo`:

```bash
./scripts/install.sh
```

Recursos configurados:
- Binário CLI em: `~/.local/bin/gerenciador_senhas`
- Launcher da GUI em: `~/.local/bin/gerenciador-gui`
- Pacote JAR em: `~/.local/share/gerenciador-senhas/gerenciador-gui.jar`
- Atalho `.desktop` registrado no menu de aplicativos do sistema.

---

### 4. Executando a Aplicação

Para executar a aplicação a partir do repositório:
```bash
./scripts/run.sh
```

Ou, se instalado em `~/.local/bin`:
```bash
gerenciador-gui
```

Para usar a versão de terminal (CLI) diretamente:
```bash
./core/gerenciador_senhas
```

---

## 🔍 Detalhes Técnicos e Auditoria

Para detalhes aprofundados sobre protocolos e decisões técnicas:
- Consulte [docs/arquitetura.md](docs/arquitetura.md) para detalhes de criptografia, derivação e persistência.
- Consulte [docs/integracao.md](docs/integracao.md) para a especificação do protocolo de IPC e a pendência de segurança registrada.
