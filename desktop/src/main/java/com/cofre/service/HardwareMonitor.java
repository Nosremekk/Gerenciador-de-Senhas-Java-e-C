package com.cofre.service;

import javafx.application.Platform;
import javafx.beans.property.BooleanProperty;
import javafx.beans.property.SimpleBooleanProperty;

import java.io.File;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public class HardwareMonitor {

    private static final BooleanProperty conectado = new SimpleBooleanProperty(false);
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

    public static synchronized void iniciarMonitoramento() {
        if (scheduler != null && !scheduler.isShutdown()) {
            return;
        }

        conectado.set(new File(obterDispositivoSerial()).exists());

        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "usb-monitor-thread");
            t.setDaemon(true);
            return t;
        });

        scheduler.scheduleAtFixedRate(() -> {
            boolean existe = new File(obterDispositivoSerial()).exists();
            if (existe != conectado.get()) {
                Platform.runLater(() -> conectado.set(existe));
            }
        }, 500, 500, TimeUnit.MILLISECONDS);
    }

    public static synchronized void pararMonitoramento() {
        if (scheduler != null) {
            scheduler.shutdownNow();
            scheduler = null;
        }
    }
}
