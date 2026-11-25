# FASE 3.10.4.1.1-R4 — Diagnóstico de Ambiente (Agente vs Fedora Real)

**Data:** 19 de novembro de 2026

---

## 1. Diagnóstico Executado

Executado no host via mecanismo oficial `flatpak-spawn --host`:
- `hostname`: `fedora`
- `whoami`: `vini` (`uid=1000(vini) gid=1000(vini) grupos=1000(vini),10(wheel),18(dialout)`)
- `/etc/os-release`: `Fedora Linux 44 (Workstation Edition)`
- `PATH`: `/usr/local/bin:/usr/bin`
- `/.flatpak-info`, `/run/.containerenv`, `/.dockerenv`: ausentes no contexto de `flatpak-spawn --host`; `/proc/self/cgroup` indica `flatpak-session-helper.service` (ponte oficial Flatpak → host).

## 2. Causa da Discrepância Anterior e Estado Real

1. O processo do IDE/agente executa dentro do runtime Flatpak (`Freedesktop SDK`), que não enxerga os pacotes RPM instalados no Fedora sem `flatpak-spawn --host`.
2. Na R3 (2026-11-17), a consulta via `flatpak-spawn --host` retornou `NO_MATCHING_RPMS` porque os pacotes ainda não estavam presentes naquele momento; na R4 (2026-11-19), os pacotes foram confirmados no host:
   - `arm-none-eabi-gcc-cs-15.2.0-4.fc44.x86_64` (`/usr/bin/arm-none-eabi-gcc`, GCC `15.2.0`)
   - `arm-none-eabi-newlib-4.5.0.20241231-5.fc44.noarch`
   - `ninja-build-1.13.2-2.fc44.x86_64` (`/usr/bin/ninja`, `1.13.2`)
   - `arm-none-eabi-objcopy` / `arm-none-eabi-size` (GNU binutils `2.45`)
   - `cmake` (`4.3.0`)
3. **Componente adicional identificado na R4**: `/usr/bin/arm-none-eabi-g++` **não está instalado** (no Fedora 44, fica no pacote separado `arm-none-eabi-gcc-cs-c++`), e o `pico-sdk 2.1.0` exige `arm-none-eabi-g++` incondicionalmente em `pico_arm_gcc_common.cmake:26`.
