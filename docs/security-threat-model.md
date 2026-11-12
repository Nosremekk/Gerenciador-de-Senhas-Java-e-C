# Modelo de Ameaças: Gerenciador de Senhas (V1 & V2)

## 1. Introdução e Escopo do Sistema

Este documento formaliza o **Modelo de Ameaças (Threat Model)** do Gerenciador de Senhas, abrangendo os três componentes do monorepo:
- **Backend Core (C):** Responsável pela lógica criptográfica com libsodium, persistência atômica, controle transacional (WAL) e comunicação serial POSIX.
- **Frontend Desktop (JavaFX):** Interface gráfica com monitoramento de periféricos e comunicação IPC V2 com o backend.
- **Hardware Token (Raspberry Pi Pico W / RP2040):** Microcontrolador executando MicroPython conectado via USB CDC (porta serial virtual).

---

## 2. Suposições de Segurança e Fronteiras de Confiança

### 2.1. Fronteiras de Confiança (Trust Boundaries)
1. **Fronteira Host/Usuário:** A máquina desktop local onde o usuário executa o aplicativo. Presume-se um sistema operacional íntegro durante o uso interativo, mas que pode ser alvo de furto físico, clonagem de disco em repouso ou processos espiões locais sem privilégios de root.
2. **Fronteira Serial Host/Dispositivo:** O canal de comunicação USB (`/dev/ttyACM*`) entre o aplicativo e o Pico W. É um barramento acessível por outros processos locais pertencentes ao mesmo grupo (`dialout`/`uucp`), por drivers do kernel e suscetível a sniffing via `strace`, eBPF ou analisadores de barramento USB.
3. **Fronteira do Dispositivo Físico (RP2040):** O Raspberry Pi Pico W é um microcontrolador de uso geral de baixo custo ($6). **Não é um Hardware Security Module (HSM) certificado**, não possui certificação Common Criteria (EAL), não dispõe de aceleradores resistentes a ataques de canais laterais (*side-channel attacks*) e não possui armazenamento resistente a tamper físico.

### 2.2. O que o Sistema NÃO Garante (Limitações Fundamentais)
- Não protege contra malware ativo de nível kernel (*ring 0 / rootkit*) ou keyloggers operando no host durante a digitação da senha mestra.
- Não impede que um invasor com posse física do Pico W e analisador lógico capture as chaves lendo o tráfego do barramento SPI Flash externa durante o boot do RP2040.

---

## 3. Matriz de Análise de Ameaças

Abaixo detalhamos as 14 ameaças avaliadas, contrastando a situação da arquitetura atual (V1) com as mitigações da arquitetura projetada (V2).

---

### AMEAÇA 01: Roubo do Arquivo Criptografado do Cofre (`senhas.dat`, `salt.bin`, `senha_mestra.txt`)
- **Capacidade do Atacante:** Acesso somente-leitura ao sistema de arquivos do usuário ou interceptação de backups remotos desprotegidos.
- **Impacto:** Alto (Confidencialidade).
- **Mitigações Atuais (V1):** O banco de dados é cifrado com XSalsa20-Poly1305. A chave é derivada por Argon2id combinado via XOR com a resposta do hardware. Sem a senha mestra e sem o hardware, o atacante precisaria quebrar o Argon2id (custo computacional interativo) e o segredo de hardware simultaneamente.
- **Mitigações Propostas (V2):** Adoção de arquitetura com Data Encryption Key (DEK) encapsulada, com parâmetros de memória e tempo do Argon2id aumentados para modo moderado/sensível e separação de domínio via HKDF-SHA256.
- **Risco Residual:** Força bruta offline da senha mestra se o invasor também obtiver a resposta do hardware ou a Recovery Key.

---

### AMEAÇA 02: Roubo do Computador sem o Pico W
- **Capacidade do Atacante:** Posse física do notebook/disco desligado ou bloqueado; posse de todos os arquivos canônicos locais.
- **Impacto:** Crítico (se os dados vazassem).
- **Mitigações Atuais (V1):** O cofre requer obrigatoriamente a presença física do Pico W para descriptografar os registros, pois $K_{final} = K_{Argon2id} \oplus K_{hardware}$. O atacante desconhece a chave de hardware de 256 bits.
- **Mitigações Propostas (V2):** Mantida a independência estrita entre os fatores. O computador roubado isoladamente não contém material criptográfico suficiente para derivar a DEK do cofre.
- **Risco Residual:** Nenhum para os dados em repouso, assumindo que a senha mestra é robusta e a Recovery Key não foi salva em arquivo de texto plano no disco.

---

### AMEAÇA 03: Roubo do Pico W sem a Senha Mestra
- **Capacidade do Atacante:** Posse física exclusiva do dispositivo USB (perdido na rua, roubado de uma mochila).
- **Impacto:** Nulo para os dados do cofre (se o computador não estiver acessível).
- **Mitigações Atuais (V1):** O Pico W contém apenas o segredo `DEVICE_SECRET_KEY`. Ele não armazena o banco de dados nem a senha do usuário.
- **Mitigações Propostas (V2):** O atacante não consegue extrair dados porque o cofre não está na placa. Mesmo que extraia `DEVICE_SECRET_KEY`, ele precisará da posse do cofre e da senha mestra para abrir qualquer dado.
- **Risco Residual:** O invasor passa a deter metade do material criptográfico se posteriormente conseguir acesso ao arquivo do cofre.

---

### AMEAÇA 04: Roubo Simultâneo do Computador e do Dispositivo Pico W
- **Capacidade do Atacante:** Posse física tanto do notebook quanto do token USB (e.g. furto de mochila corporativa com ambos dentro).
- **Impacto:** Crítico (Tentativa de quebra por força bruta).
- **Mitigações Atuais (V1):** O atacante conecta o Pico W e pode tentar ataques de dicionário locais contra a senha mestra chamando repetidamente `./core/gerenciador_senhas --ipc-v2 AUTH`. Como o hardware não implementa atraso progressivo forçado em hardware nem bloqueio permanente após $N$ tentativas (o rate-limit de 3 tentativas na V1 reside no software em C, podendo ser contornado por um binário atacante), a taxa de tentativas é limitada apenas pelo tempo do Argon2id e comunicação USB serial (~10 tentativas por segundo).
- **Mitigações Propostas (V2):** O firmware V2 implementa **Rate Limiting em Hardware (Hardware-Enforced Delay)**: cada tentativa de autenticação impõe um atraso de hardware obrigatório de 1 a 2 segundos antes de emitir a resposta. Além disso, o Argon2id no host é configurado com parâmetros reforçados (MEMLIMIT_MODERATE).
- **Risco Residual:** Se o usuário escolher uma senha mestra fraca (ex.: 6 caracteres simples), o ataque de força bruta ainda poderá ter sucesso em dias ou semanas.

---

### AMEAÇA 05: Captura de Tráfego USB Serial (Sniffing Local)
- **Capacidade do Atacante:** Processo executando sob o mesmo UID ou com acesso a `/dev/ttyACM0` (membro do grupo `dialout`), ou script executando `strace` / `sysdig` / eBPF no descritor de arquivo serial.
- **Impacto:** Crítico na V1 (Vazamento total do fator de hardware).
- **Mitigações Atuais (V1):** **NENHUMA.** O tráfego serial transita em texto plano hexadecimal. Qualquer processo que leia `/dev/ttyACM0` grava os 64 caracteres da resposta.
- **Mitigações Propostas (V2):** Autenticação dinâmica por desafio-resposta mutável a cada sessão. A resposta transmitida não é uma chave estática utilizável diretamente.
- **Risco Residual:** Em um sistema totalmente comprometido onde o invasor possui permissões para injetar código na memória do processo C em execução, o segredo descriptografado em RAM pode ser lido.

---

### AMEAÇA 06: Replay de Respostas Anteriores do Hardware
- **Capacidade do Atacante:** Captura da resposta emitida pelo Pico W em uma autenticação legítima anterior para usá-la posteriormente sem o dispositivo conectado.
- **Impacto:** Crítico na V1 (Bypass total da proteção de hardware).
- **Mitigações Atuais (V1):** **Vulnerável.** O desafio enviado pelo host é sempre o `salt` estático do cofre. A resposta do Pico W é idêntica em 100% dos logins. Um script pode emular o Pico W respondendo sempre a mesma string.
- **Mitigações Propostas (V2):** **Resistência estrita a Replay:** O protocolo de liveness exige um nonce aleatório fresco de 256 bits gerado pelo host ($N_{host}$) por CSPRNG a cada sessão. O token assina $(N_{host} \parallel N_{token} \parallel \text{Context})$. Respostas antigas são sumariamente rejeitadas pelo backend.
- **Risco Residual:** Zero contra ataques de replay direto.

---

### AMEAÇA 07: Firmware Modificado ou Dispositivo Falsificado / Emulado
- **Capacidade do Atacante:** Inserir um dispositivo USB genérico emulando `/dev/ttyACM0` ou gravar firmware modificado no Pico W.
- **Impacto:** Negação de serviço ou tentativa de extração de desafios.
- **Mitigações Atuais (V1):** O software aceita qualquer dispositivo que responda 64 hexadecimais na porta serial. No entanto, se o dispositivo não possuir o `DEVICE_SECRET_KEY` correto, a chave derivada será inválida e o XSalsa20-Poly1305 falhará na verificação do MAC (acesso negado).
- **Mitigações Propostas (V2):** Validação mútua baseada em atestação de chave pública ou autenticação mútua HMAC com verificação estrita de protocolo e handshake.
- **Risco Residual:** Um dispositivo falsificado sem o segredo original continua incapaz de abrir o cofre.

---

### AMEAÇA 08: Malware Executado no Computador Autenticado
- **Capacidade do Atacante:** Execução de código arbitrário na sessão ativa do usuário enquanto o cofre está desbloqueado.
- **Impacto:** Crítico (Extração de credenciais decifradas da memória).
- **Mitigações Atuais (V1):** O backend C aplica `umask(0077)`, bloqueio com `flock(LOCK_EX)` e `sodium_memzero()` após o uso de buffers sensíveis.
- **Mitigações Propostas (V2):** Bloqueio de páginas de memória com `sodium_mlock()` para impedir descarte em swap/disco, limpeza periódica de sessões inativas e destruição imediata da DEK após operações.
- **Risco Residual:** Inerente à arquitetura de computadores: se a máquina está ativamente infectada por malware com capacidade de ler a memória do processo durante a execução, nenhum hardware externo consegue impedir a leitura dos dados já descriptografados em RAM.

---

### AMEAÇA 09: Extração Física do Segredo da Memória Flash SPI Externa do RP2040
- **Capacidade do Atacante:** Posse física do Pico W, estação de solda, gravador SPI CH341A ou analisador lógico ($15).
- **Impacto:** Alto (Extração da chave de hardware do dispositivo).
- **Mitigações Atuais (V1):** **Nenhuma.** O arquivo `device_config.py` é gravado em texto puro na flash SPI W25Q16JV externa.
- **Mitigações Propostas (V2):** 
  1. No RP2040: Ofuscação de código e compilação do segredo em bytecode binário nativo pré-compilado (`.mpy`), além de recomendações para bloqueio de SWD.
  2. Arquitetural: Documentar explicitamente essa limitação e prever suporte a microcontroladores com Secure Boot e eFuses de hardware invioláveis (RP2350 ou chip auxiliar ATECC608A).
- **Risco Residual:** No RP2040, a posse física do dispositivo por um laboratório especializado permite a extração das chaves. O cofre permanece protegido se a senha mestra for de alta entropia.

---

### AMEAÇA 10: Perda, Destruição Física, Queima ou Corrupção do Pico W
- **Capacidade do Atacante:** Nenhuma (Falha acidental, oxidação ou queima elétrica).
- **Impacto:** **CATASTRÓFICO na V1 (Perda permanente e irreversível de 100% das senhas do usuário).**
- **Mitigações Atuais (V1):** **INEXISTENTES.** Se a placa queimar, o cofre é irrecuperável.
- **Mitigações Propostas (V2):** **Emergency Recovery Key (ERK):** Criação de um slot secundário de desbloqueio encapsulando a Data Encryption Key (DEK) com uma chave mnemônica de 256 bits (24 palavras BIP-39) gerada na criação do cofre. O usuário pode recuperar seu cofre integralmente sem a presença física do Pico W.
- **Risco Residual:** Perda dos dados apenas se o usuário perder simultaneamente o Pico W E a anotação física da Recovery Key.

---

### AMEAÇA 11: Falha de Energia ou Interrupção Abrupta durante a Migração V1 $\rightarrow$ V2
- **Capacidade do Atacante:** Falha não-maliciosa (desligamento do PC, bateria esgotada, SIGKILL).
- **Impacto:** Corrupção do cofre durante a transição de formatos.
- **Mitigações Atuais (V1):** O monorepo possui o motor transacional WAL com journaling (`core/transacao.c`).
- **Mitigações Propostas (V2):** O processo de migração V1 $\rightarrow$ V2 utiliza o motor WAL existente em duas fases (Two-Phase Commit). O cofre V1 original permanece canônico e intocado até que o cofre V2 seja completamente gerado, fsync'ed, decifrado e validado com sucesso em disco. Em caso de queda, a inicialização executa rollback determinístico.
- **Risco Residual:** Zero perda de dados.

---

### AMEAÇA 12: Interrupção Abrupta durante a Rotação Transacional de Chaves
- **Capacidade do Atacante:** Corte de energia durante `CHANGE_MASTER`.
- **Impacto:** Inconsistência entre senhas e banco de dados.
- **Mitigações Atuais (V1 / FASE 3.3):** Protegido pelo Write-Ahead Journaling com estados explícitos (`PREPARING`, `STAGED`, `COMMITTED`, `FINALIZED`), manifestos SHA-256 e recuperação idempotente.
- **Mitigações Propostas (V2):** Manutenção do motor transacional com suporte estendido ao novo cabeçalho V2.
- **Risco Residual:** Zero corrupção silenciosa; fail-safe comprovado por 13 testes de injeção de falhas.

---

### AMEAÇA 13: Corrupção ou Adulteração de Arquivos de Metadados / Cabeçalho
- **Capacidade do Atacante:** Setores defeituosos de disco ou modificação manual do cabeçalho do cofre.
- **Impacto:** Comportamento indefinido ou falhas silenciosas.
- **Mitigações Atuais (V1):** Se `senha_mestra.txt` for corrompida, o login falha. Se `senhas.dat` for corrompido, o Poly1305 MAC falha.
- **Mitigações Propostas (V2):** O cabeçalho do cofre V2 é autenticado como Dados Adicionais Autenticados (AAD - Associated Authenticated Data) no envelope AEAD. Qualquer alteração em um único bit dos metadados invalida a autenticação antes de qualquer tentativa de processamento de registros.
- **Risco Residual:** Detectado e bloqueado de forma fail-safe.

---

### AMEAÇA 14: Comprometimento ou Vazamento da Recovery Key de Emergência
- **Capacidade do Atacante:** Acesso físico à folha de papel onde a Recovery Key foi anotada.
- **Impacto:** Crítico (se o atacante também possuir o arquivo do cofre e a senha mestra, ou se o design da Recovery Key permitir contornar a senha mestra).
- **Mitigações Propostas (V2):** **Encapsulamento de Dois Fatores na Recuperação:** A Recovery Key substitui estritamente o fator de hardware, exigindo ainda a digitação da senha mestra:
  $$\text{Chave de Desbloqueio} = KDF(\text{Senha Mestra}) \oplus K_{recovery}$$
  Alternativamente, se projetado como bypass de senha (recuperação de desastre total), deve exigir um segredo de 256 bits de altíssima entropia. Recomendamos que a Recovery Key substitua apenas o hardware ou utilize derivação conjunta.
- **Risco Residual:** O usuário deve tratar o papel da Recovery Key com o mesmo cuidado físico que um certificado de custódia financeira.
