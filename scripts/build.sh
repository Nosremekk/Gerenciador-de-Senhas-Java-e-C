#!/usr/bin/env bash
# ==============================================================================
# Script de Compilação Completa do Monorepo (Core C + Desktop JavaFX)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "=== [1/2] Compilando Core em C (gerenciador_senhas) ==="
make -C "${ROOT_DIR}/core" clean
make -C "${ROOT_DIR}/core"
echo "✔ Core em C compilado com sucesso em: ${ROOT_DIR}/core/gerenciador_senhas"

echo ""
echo "=== [2/2] Compilando Desktop JavaFX (Fat JAR) ==="
mvn -f "${ROOT_DIR}/desktop/pom.xml" clean package -DskipTests
echo "✔ Desktop JavaFX compilado com sucesso em: ${ROOT_DIR}/desktop/target/gerenciador-gui-1.0-SNAPSHOT.jar"

echo ""
echo "🎉 Build completo finalizado com sucesso!"
