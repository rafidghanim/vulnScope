package com.vulnscope.service;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ThemeServiceTest {
    @Test
    void persistsSelectedThemeAndFallsBackToDark(@TempDir Path tempDir) throws Exception {
        Path config = tempDir.resolve("theme.txt");
        ThemeService service = new ThemeService(config);
        assertEquals(ThemeService.Theme.DARK, service.getCurrentTheme());

        service.setTheme(ThemeService.Theme.LIGHT, null);
        assertEquals(ThemeService.Theme.LIGHT, new ThemeService(config).getCurrentTheme());

        Files.writeString(config, "UNKNOWN_THEME");
        assertEquals(ThemeService.Theme.DARK, new ThemeService(config).getCurrentTheme());
    }
}
