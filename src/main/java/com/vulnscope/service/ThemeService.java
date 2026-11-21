package com.vulnscope.service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import javafx.scene.Parent;
import javafx.scene.Scene;

/** Manages the active UI theme and persists user selection across restarts. */
public class ThemeService {
    public enum Theme {
        DARK("Dark (Default)", "theme-dark"),
        LIGHT("Light", "theme-light"),
        MIDNIGHT("Midnight Violet", "theme-midnight"),
        TERMINAL("Terminal Green", "theme-terminal");

        private final String displayName;
        private final String styleClass;

        Theme(String displayName, String styleClass) {
            this.displayName = displayName;
            this.styleClass = styleClass;
        }

        public String getStyleClass() { return styleClass; }

        @Override
        public String toString() { return displayName; }

        public static Theme fromName(String name) {
            if (name == null) return DARK;
            for (Theme theme : values()) {
                if (theme.name().equalsIgnoreCase(name.trim())) return theme;
            }
            return DARK;
        }
    }

    private final Path configFile;
    private Theme currentTheme;

    public ThemeService() {
        this(Path.of(System.getProperty("user.home"), ".vulnscope", "theme.txt"));
    }

    ThemeService(Path configFile) {
        this.configFile = configFile;
        this.currentTheme = loadSaved();
    }

    public Theme getCurrentTheme() { return currentTheme; }

    public void setTheme(Theme theme, Scene scene) {
        if (theme == null) return;
        this.currentTheme = theme;
        try {
            if (configFile.getParent() != null) Files.createDirectories(configFile.getParent());
            Files.writeString(configFile, theme.name());
        } catch (IOException ignored) {
            // Theme still applies in-memory for the active session.
        }
        apply(scene);
    }

    public void apply(Scene scene) {
        if (scene == null || scene.getRoot() == null) return;
        Parent root = scene.getRoot();
        for (Theme theme : Theme.values()) {
            root.getStyleClass().remove(theme.getStyleClass());
        }
        root.getStyleClass().add(currentTheme.getStyleClass());
    }

    private Theme loadSaved() {
        try {
            if (Files.isRegularFile(configFile)) return Theme.fromName(Files.readString(configFile));
        } catch (IOException ignored) {
            // Fall back to default theme if config cannot be read.
        }
        return Theme.DARK;
    }
}
