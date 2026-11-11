#!/usr/bin/env bash
# ==============================================================================
# Script de Instalacao do Monorepo no Espaco do Usuario (~/.local)
# Nao requer privilegios de superusuario (sudo)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/128x128/apps"
SHARE_DIR="${HOME}/.local/share/gerenciador-senhas"

echo "=== [1/4] Garantindo diretorios de instalacao em ~/.local ==="
mkdir -p "${BIN_DIR}" "${APP_DIR}" "${ICON_DIR}" "${SHARE_DIR}"

echo ""
echo "=== [2/4] Compilando e instalando Core em C ==="
make -C "${ROOT_DIR}/core" all
make -C "${ROOT_DIR}/core" install PREFIX="${BIN_DIR}"
echo "✔ Binario instalado em: ${BIN_DIR}/gerenciador_senhas"

echo ""
echo "=== [3/4] Compilando e instalando Desktop JavaFX ==="
JAR_SOURCE="${ROOT_DIR}/desktop/target/gerenciador-gui-1.0-SNAPSHOT.jar"
if [ ! -f "${JAR_SOURCE}" ]; then
    echo "Fat JAR nao encontrado. Compilando pacote desktop..."
    mvn -f "${ROOT_DIR}/desktop/pom.xml" clean package -DskipTests
fi

cp "${JAR_SOURCE}" "${SHARE_DIR}/gerenciador-gui.jar"

cat << 'EOF' > "${BIN_DIR}/gerenciador-gui"
#!/bin/bash
exec java -jar "$HOME/.local/share/gerenciador-senhas/gerenciador-gui.jar" "$@"
EOF
chmod +x "${BIN_DIR}/gerenciador-gui"
echo "✔ Launcher instalado em: ${BIN_DIR}/gerenciador-gui"

echo ""
echo "=== [4/4] Instalando icones e entrada no menu de aplicativos (.desktop) ==="
cat << 'EOF' > "${ICON_DIR}/gerenciador-senhas.svg"
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">
  <rect width="128" height="128" rx="24" fill="#1e1e2e"/>
  <rect x="28" y="52" width="72" height="52" rx="12" fill="#8aadf4"/>
  <path d="M42 52V36a22 22 0 0 1 44 0v16" fill="none" stroke="#eed49f" stroke-width="10" stroke-linecap="round"/>
  <circle cx="64" cy="74" r="6" fill="#181926"/>
  <path d="M64 78v12" stroke="#181926" stroke-width="4" stroke-linecap="round"/>
</svg>
EOF

cat << EOF > "${APP_DIR}/gerenciador-senhas.desktop"
[Desktop Entry]
Name=Cofre de Senhas (HSM)
Comment=Gerenciador de Senhas com 2FA Fisico (Raspberry Pi Pico W)
Exec=${BIN_DIR}/gerenciador-gui
Icon=gerenciador-senhas
Terminal=false
Type=Application
Categories=Utility;Security;
StartupNotify=true
EOF

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${APP_DIR}" 2>/dev/null || true
fi

echo "✔ Entrada .desktop registrada com sucesso!"
echo ""
echo "🎉 Instalacao concluida com sucesso!"
echo "Certifique-se de que '${BIN_DIR}' esteja no seu PATH caso deseje rodar via terminal."
