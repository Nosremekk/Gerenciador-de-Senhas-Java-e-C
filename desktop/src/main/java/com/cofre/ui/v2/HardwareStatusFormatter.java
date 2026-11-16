package com.cofre.ui.v2;

import com.cofre.service.HardwareMonitor;

/**
 * Formata os 5 estados de hardware do Pico W para exibição consistente na interface.
 */
public final class HardwareStatusFormatter {

    private HardwareStatusFormatter() {
    }

    public record StatusView(String text, String styleClass) {
    }

    public static StatusView format(HardwareMonitor.HardwareState state, String port) {
        String portaExibicao = (port != null && !port.isBlank()) ? port : "/dev/ttyACM0";
        if (state == null) {
            return new StatusView("○ Chave física ausente (" + portaExibicao + ")", "status-disconnected");
        }
        return switch (state) {
            case ABSENT -> new StatusView(
                    "○ Chave física ausente (" + portaExibicao + ")", "status-disconnected");
            case PRESENT_UNVERIFIED -> new StatusView(
                    "◐ Dispositivo presente — verificando firmware...", "status-pending");
            case V1_LEGACY -> new StatusView(
                    "● Pico W V1 legado detectado (" + portaExibicao + ")", "status-pending");
            case V2_READY -> new StatusView(
                    "● Pico W V2 pronto (" + portaExibicao + ")", "status-connected");
            case COMMUNICATION_ERROR -> new StatusView(
                    "⚠ Falha de comunicação com Pico W (" + portaExibicao + ")", "status-disconnected");
        };
    }
}
