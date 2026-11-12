# Firmware MicroPython — Raspberry Pi Pico W (Protocolo V1)

Este diretório contém o firmware MicroPython para o **Raspberry Pi Pico W**, utilizado como token de autenticação física (segundo fator de criptografia por hardware) do Gerenciador de Senhas.

> [!CAUTION]
> ### AVISO CRÍTICO DE SEGURANÇA
> **Alterar o segredo (`DEVICE_SECRET_KEY`) ou o algoritmo de um dispositivo já associado a um cofre tornará todos os dados armazenados PERMANENTEMENTE INACESSÍVEIS.**
>
> A chave física derivada pelo microcontrolador é combinada via operação XOR diretamente com a chave derivada da senha mestra por software (`Argon2id`). Sem a exata mesma chave de hardware, a decriptação do cofre é matematicamente impossível.

---

## 1. Papel do Raspberry Pi Pico W na Arquitetura

O Raspberry Pi Pico W atua como um elemento de hardware independente para proteção do cofre:
- Mesmo que um invasor descubra a senha mestra textual (por keylogger, força bruta ou vazamento), ele **não conseguirá abrir o cofre** sem a presença da chave física conectada na porta USB.
- Mesmo que o dispositivo físico seja roubado, o invasor **não conseguirá abrir o cofre** sem a senha mestra do usuário.
- A chave mestra final de decriptação é obtida por:
  $$K_{master} = KDF_{Argon2id}(\text{senha}, \text{salt}) \oplus K_{hardware}$$

---

## 2. Requisitos de Hardware

1. Placa **Raspberry Pi Pico W** (ou Raspberry Pi Pico padrão com RP2040).
2. Cabo **Micro-USB com suporte a dados** (não utilizar cabos apenas de carregamento).
3. Computador executando **Linux (Fedora / Debian / Ubuntu)**.

---

## 3. Instalação do MicroPython no Pico W

1. Baixe o firmware oficial mais recente do MicroPython (formato `.uf2`) para o Raspberry Pi Pico W em:
   [https://micropython.org/download/RPI_PICO_W/](https://micropython.org/download/RPI_PICO_W/)
2. Conecte o cabo USB ao computador mantendo pressionado o botão **BOOTSEL** da placa.
3. Solte o botão após conectar. Uma unidade de armazenamento em massa chamada `RPI-RP2` será montada no Linux.
4. Copie o arquivo `.uf2` baixado para a unidade `RPI-RP2`:
   ```bash
   cp rp2-pico-w-latest.uf2 /run/media/$USER/RPI-RP2/
   ```
5. A placa reinicializará automaticamente e começará a rodar o MicroPython com suporte à porta serial USB CDC (normalmente `/dev/ttyACM0`).

---

## 4. Provisionamento da Chave Individual (`device_config.py`)

O firmware não utiliza uma chave universal compartilhada. Cada usuário/dispositivo deve provisionar sua própria chave:

1. Gere uma chave secreta aleatória de 32 bytes (256 bits):
   ```bash
   python3 -c "import secrets; print(repr(secrets.token_bytes(32)))"
   ```
2. Crie o arquivo `device_config.py` a partir do modelo de exemplo:
   ```bash
   cp device_config.example.py device_config.py
   ```
3. Abra `device_config.py` e insira a chave gerada:
   ```python
   DEVICE_SECRET_KEY = b"\xfa\x82...[sua chave de 32 bytes]..."
   ```

> [!WARNING]
> Guarde uma cópia de segurança segura e offline (ex.: escrita em papel protegido em cofre físico) da sua `DEVICE_SECRET_KEY`. O arquivo `device_config.py` é ignorado pelo `.gitignore` e **nunca deve ser versionado**.

---

## 5. Transferência dos Arquivos para o Pico W

Utilize a ferramenta oficial `mpremote` (ou `rshell` / IDE Thonny):

1. Instale o `mpremote` via pip (ou gerenciador do sistema):
   ```bash
   pip install mpremote
   ```
2. Copie os arquivos para a raiz da memória flash do Pico W:
   ```bash
   mpremote connect /dev/ttyACM0 cp device_config.py :device_config.py
   mpremote connect /dev/ttyACM0 cp main.py :main.py
   ```
3. Reinicie a execução suave do MicroPython:
   ```bash
   mpremote connect /dev/ttyACM0 soft-reset
   ```

Quando o Pico W inicializar, ele executará automaticamente o arquivo `main.py`.

---

## 6. Comunicação Serial USB e Protocolo V1

- **Interface:** USB CDC ACM (Virtual Serial Port).
- **Configuração:** 115200 baud, 8 bits de dados, sem paridade, 1 stop bit (`115200 8N1`).
- **Fluxo:**
  1. O host (backend em C) envia o `salt` do cofre (16 bytes representados como 32 caracteres hexadecimais minúsculos) seguido de `\n`.
  2. O Pico W lê a linha via `sys.stdin`, decodifica o hexadecimal e processa o desafio.
  3. O Pico W responde pela `sys.stdout` com 32 bytes de digest (64 caracteres hexadecimais) seguidos de `\n`.
  4. Em caso de dados inválidos ou erro de configuração, o firmware responde `ERRO\n` ou `ERRO_CONFIG\n`.

---

## 7. Configuração da Porta Serial no Linux (`PICO_SERIAL_PORT`)

Por padrão, o Linux reconhece o dispositivo como `/dev/ttyACM0`.

1. **Permissões de Acesso sem sudo:**
   Adicione seu usuário ao grupo `dialout` (ou `uucp` dependendo da distribuição):
   ```bash
   sudo usermod -aG dialout $USER
   # No Fedora:
   sudo usermod -aG dialout,uucp $USER
   ```
   *(Faça logout e login novamente para aplicar a alteração de grupo).*

2. **Porta Alternativa:**
   Caso possua outros dispositivos seriais ou o Pico W assuma `/dev/ttyACM1`, exporte a variável de ambiente:
   ```bash
   export PICO_SERIAL_PORT=/dev/ttyACM1
   ```
   Tanto o backend em C (`core`) quanto a interface JavaFX (`desktop`) reconhecem e utilizam `PICO_SERIAL_PORT`.

---

## 8. Divergência Criptográfica: SHA-256 Concatenado vs. HMAC-SHA256

Na documentação preliminar do projeto original, a operação era citada como "HMAC-SHA256". No entanto, a análise do código do firmware legado demonstrou que a operação real executada é:
$$\text{Digest} = \text{SHA256}(\text{DEVICE\_SECRET\_KEY} \parallel \text{desafio\_bytes})$$

### Implicações:
- A concatenação direta simples $H(K \parallel M)$ em funções Merkle-Damgård como SHA-256 é teoricamente suscetível a ataques de extensão de comprimento (*length-extension attacks*) caso o tamanho do segredo seja desconhecido e a mensagem possua comprimento arbitrário. No caso do cofre, o desafio é de comprimento estrito (16 bytes).
- **Decisão de Compatibilidade:** Para preservar a compatibilidade estrita com os cofres legados em operação, o algoritmo **não foi alterado nesta versão V1**. Alterar para HMAC padronizado geraria saídas completamente diferentes e corromperia o acesso a todos os dados existentes.

---

## 9. Limitações de Segurança do Microcontrolador RP2040

O Raspberry Pi Pico W é uma plataforma de prototipagem e aprendizagem de baixo custo, não um Elemento Seguro dedicado (*Secure Element* / Smartcard / HSM):

1. **Memória Flash Externa SPI (XIP):** O chip RP2040 não possui memória de programa interna. O firmware e o arquivo `device_config.py` residem em um chip de memória Flash SPI externa (Winbond). Um atacante com posse física e um analisador lógico pode interceptar o tráfego do barramento SPI durante o boot e extrair o segredo.
2. **Ausência de eFuses Criptográficos:** O RP2040 original não dispõe de eFuses protegidos por hardware para gravação de chaves raiz invioláveis.
3. **Interface SWD Ativa:** Se os pinos de depuração SWD não forem desativados ou protegidos fisicamente, a memória RAM e registradores podem ser inspecionados via debugger (OpenOCD / Picoprobe).

---

## 10. Riscos de Perda do Dispositivo ou da Chave

- O sistema legado V1 **não possui mecanismo de recuperação de emergência por software** (Recovery Key).
- Caso o Raspberry Pi Pico W seja danificado, sofra curto-circuito, queima por estática ou extravio, os dados do cofre só poderão ser recuperados caso o usuário possua a anotação manual de backup da sua `DEVICE_SECRET_KEY` para regravação em uma nova placa Pico W.

---

## 11. Roadmap para Futura Migração (Protocolo V2)

A futura versão V2 do protocolo de hardware (especificada em [`docs/hardware-v2-architecture.md`](../../docs/hardware-v2-architecture.md)) resolverá essas deficiências arquiteturais:
- **Separação de Papéis:** Prova de presença dinâmica com nonces aleatórios (*liveness*) separada da chave de cofre.
- **Resistência a Replay:** O tráfego serial será encriptado e autenticado por sessão efêmera (Noise Protocol / ChaCha20-Poly1305).
- **Mecanismo de Recovery Key:** Geração de 24 palavras mnemônicas (BIP-39) no momento da criação do cofre para recuperação segura em caso de perda da placa física.
- **Migração Assistida:** O aplicativo desktop auxiliará a rotação transacional do cofre da V1 para a V2 sem risco de perda de credenciais.
