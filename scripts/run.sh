#!/usr/bin/env bash
# ==============================================================================
# Script de Execucao Local do Gerenciador de Senhas
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

CORE_BIN="${ROOT_DIR}/core/gerenciador_senhas"
JAR_PATH="${ROOT_DIR}/desktop/target/gerenciador-gui-1.0-SNAPSHOT.jar"

# 1. Garante que o Core C esta compilado
if [ ! -f "${CORE_BIN}" ]; then
    echo "Compilando backend em C..."
    make -C "${ROOT_DIR}/core" all
fi

# 2. Adiciona o diretorio core ao PATH para execucao direta se nao estiver em ~/.local/bin
export PATH="${ROOT_DIR}/core:${PATH}"

# 3. Garante que o JAR do desktop esta compilado
if [ ! -f "${JAR_PATH}" ]; then
    echo "Compilando frontend JavaFX..."
    mvn -f "${ROOT_DIR}/desktop/pom.xml" clean package -DskipTests
fi

echo "Iniciando Cofre de Senhas..."
exec java -jar "${JAR_PATH}" "$@"
