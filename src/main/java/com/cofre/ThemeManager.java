package com.cofre;

import javafx.application.Platform;
import javafx.beans.property.ObjectProperty;
import javafx.beans.property.ReadOnlyObjectProperty;
import javafx.beans.property.SimpleObjectProperty;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Tooltip;

import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.prefs.Preferences;

public class ThemeManager {

    public enum Theme {
        DARK("Escuro", "/dark-theme.css", "🌙"),
        LIGHT("Claro", "/light-theme.css", "☀️");

        private final String nome;
        private final String cssPath;
        private final String icone;

        Theme(String nome, String cssPath, String icone) {
            this.nome = nome;
            this.cssPath = cssPath;
            this.icone = icone;
        }

        public String getNome() {
            return nome;
        }

        public String getCssPath() {
            return cssPath;
        }

        public String getIcone() {
            return icone;
        }
    }

    private static final String PREF_KEY_THEME = "app_theme_mode";
    private static final Preferences prefs = Preferences.userNodeForPackage(ThemeManager.class);
    private static final ObjectProperty<Theme> themeProperty;
    private static final List<WeakReference<Scene>> activeScenes = new ArrayList<>();

    static {
        String saved = prefs.get(PREF_KEY_THEME, Theme.DARK.name());
        Theme initial;
        try {
            initial = Theme.valueOf(saved);
        } catch (Exception e) {
            initial = Theme.DARK;
        }
        themeProperty = new SimpleObjectProperty<>(initial);
    }

    public static Theme getCurrentTheme() {
        return themeProperty.get();
    }

    public static ReadOnlyObjectProperty<Theme> themeProperty() {
        return themeProperty;
    }

    public static boolean isDarkMode() {
        return getCurrentTheme() == Theme.DARK;
    }

    public static void toggleTheme() {
        setTheme(isDarkMode() ? Theme.LIGHT : Theme.DARK);
    }

    public static void setTheme(Theme theme) {
        if (theme == null) return;
        themeProperty.set(theme);
        try {
            prefs.put(PREF_KEY_THEME, theme.name());
        } catch (Exception ignored) {
        }

        Platform.runLater(() -> {
            Iterator<WeakReference<Scene>> itScenes = activeScenes.iterator();
            while (itScenes.hasNext()) {
                Scene scene = itScenes.next().get();
                if (scene != null) {
                    aplicarCssNaCena(scene);
                } else {
                    itScenes.remove();
                }
            }
        });
    }

    public static void applyTheme(Scene scene) {
        if (scene == null) return;

        boolean exists = false;
        for (WeakReference<Scene> ref : activeScenes) {
            if (ref.get() == scene) {
                exists = true;
                break;
            }
        }
        if (!exists) {
            activeScenes.add(new WeakReference<>(scene));
        }

        aplicarCssNaCena(scene);
    }

    private static void aplicarCssNaCena(Scene scene) {
        try {
            String darkUrl = ThemeManager.class.getResource(Theme.DARK.getCssPath()) != null
                    ? ThemeManager.class.getResource(Theme.DARK.getCssPath()).toExternalForm() : null;
            String lightUrl = ThemeManager.class.getResource(Theme.LIGHT.getCssPath()) != null
                    ? ThemeManager.class.getResource(Theme.LIGHT.getCssPath()).toExternalForm() : null;

            if (darkUrl != null) scene.getStylesheets().remove(darkUrl);
            if (lightUrl != null) scene.getStylesheets().remove(lightUrl);

            String targetUrl = ThemeManager.class.getResource(getCurrentTheme().getCssPath()) != null
                    ? ThemeManager.class.getResource(getCurrentTheme().getCssPath()).toExternalForm() : null;

            if (targetUrl != null && !scene.getStylesheets().contains(targetUrl)) {
                scene.getStylesheets().add(targetUrl);
            }
        } catch (Exception e) {
            System.err.println("Erro ao aplicar tema: " + e.getMessage());
        }
    }

    public static Button criarBotaoAlternarTema() {
        Button btn = new Button();
        btn.getStyleClass().add("btn-theme-toggle");
        atualizarTextoBotao(btn, getCurrentTheme());
        themeProperty.addListener((obs, antigo, novo) -> atualizarTextoBotao(btn, novo));
        btn.setOnAction(e -> toggleTheme());
        return btn;
    }

    private static void atualizarTextoBotao(Button btn, Theme theme) {
        if (theme == Theme.DARK) {
            btn.setText("☀️ Claro");
            btn.setTooltip(new Tooltip("Mudar para Modo Claro"));
        } else {
            btn.setText("🌙 Escuro");
            btn.setTooltip(new Tooltip("Mudar para Modo Escuro"));
        }
    }
}
