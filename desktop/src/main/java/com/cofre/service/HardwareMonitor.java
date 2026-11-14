package com.cofre.service;

import com.cofre.service.v2.HardwareProbeResult;
import javafx.application.Platform;
import javafx.beans.property.BooleanProperty;
import javafx.beans.property.ObjectProperty;
import javafx.beans.property.ReadOnlyObjectProperty;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.beans.property.SimpleObjectProperty;

import java.io.File;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

public class HardwareMonitor {

    public enum HardwareState {
        ABSENT,
        PRESENT_UNVERIFIED,
        V1_LEGACY,
        V2_READY,
        COMMUNICATION_ERROR
    }

    private static final BooleanProperty conectado = new SimpleBooleanProperty(false);
    private static final ObjectProperty<HardwareState> hardwareState =
            new SimpleObjectProperty<>(HardwareState.ABSENT);
    private static final AtomicBoolean paused = new AtomicBoolean(false);
    private static final AtomicInteger pollTick = new AtomicInteger(0);
    private static volatile Function<String, HardwareProbeResult> probeProvider =
            BackendService::sondarHardware;
    private static ScheduledExecutorService scheduler;

    public static String obterDispositivoSerial() {
        String env = System.getenv("PICO_SERIAL_PORT");
        if (env != null && !env.isBlank()) {
            return env.trim();
        }
        return "/dev/ttyACM0";
    }

    public static BooleanProperty conectadoProperty() {
        return conectado;
    }

    public static boolean isConectado() {
        return conectado.get();
    }

    public static ReadOnlyObjectProperty<HardwareState> hardwareStateProperty() {
        return hardwareState;
    }

    public static HardwareState getHardwareState() {
        return hardwareState.get();
    }

    /**
     * Pausa ou retoma a sondagem ativa ({@code PROBE_HW}) para evitar contenção
     * na porta serial durante operações de autenticação, migração ou reprovisionamento.
     */
    public static void setPaused(boolean value) {
        paused.set(value);
    }

    public static boolean isPaused() {
        return paused.get();
    }

    /**
     * Permite injetar um provedor de sondagem em testes automatizados.
     */
    public static void setProbeProviderForTests(Function<String, HardwareProbeResult> provider) {
        probeProvider = (provider != null) ? provider : BackendService::sondarHardware;
    }

    public static synchronized void iniciarMonitoramento() {
        if (scheduler != null && !scheduler.isShutdown()) {
            return;
        }

        boolean existeInicial = new File(obterDispositivoSerial()).exists();
        conectado.set(existeInicial);
        hardwareState.set(existeInicial ? HardwareState.PRESENT_UNVERIFIED : HardwareState.ABSENT);
        pollTick.set(0);

        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "usb-monitor-thread");
            t.setDaemon(true);
            return t;
        });

        scheduler.scheduleAtFixedRate(HardwareMonitor::executarCicloSondagem,
                500, 500, TimeUnit.MILLISECONDS);
    }

    static void executarCicloSondagem() {
        if (paused.get()) {
            return;
        }
        String porta = obterDispositivoSerial();
        boolean existe = new File(porta).exists();
        if (!existe) {
            atualizarEstado(false, HardwareState.ABSENT);
            return;
        }

        HardwareState atual = hardwareState.get();
        int tick = pollTick.getAndIncrement();
        boolean deveSondar = (atual == HardwareState.ABSENT
                || atual == HardwareState.PRESENT_UNVERIFIED
                || atual == HardwareState.COMMUNICATION_ERROR
                || (tick % 6 == 0));

        if (!deveSondar) {
            atualizarEstado(true, atual);
            return;
        }

        HardwareProbeResult res = probeProvider.apply(porta);
        HardwareState novoEstado = mapearResultadoSondagem(res);
        atualizarEstado(true, novoEstado);
    }

    public static HardwareState mapearResultadoSondagem(HardwareProbeResult res) {
        if (res == null) {
            return HardwareState.COMMUNICATION_ERROR;
        }
        return switch (res) {
            case V2 -> HardwareState.V2_READY;
            case V1 -> HardwareState.V1_LEGACY;
            case NONE -> HardwareState.COMMUNICATION_ERROR;
        };
    }

    private static void atualizarEstado(boolean novoConectado, HardwareState novoEstado) {
        if (novoConectado == conectado.get() && novoEstado == hardwareState.get()) {
            return;
        }
        Runnable apply = () -> {
            conectado.set(novoConectado);
            hardwareState.set(novoEstado);
        };
        try {
            if (Platform.isFxApplicationThread()) {
                apply.run();
            } else {
                Platform.runLater(apply);
            }
        } catch (IllegalStateException toolkitNotInitialized) {
            apply.run();
        }
    }

    public static synchronized void pararMonitoramento() {
        if (scheduler != null) {
            scheduler.shutdownNow();
            scheduler = null;
        }
    }
}
