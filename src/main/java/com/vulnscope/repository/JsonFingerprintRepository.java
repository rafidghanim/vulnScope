package com.vulnscope.repository;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import com.vulnscope.model.FingerprintDefinition;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

/** Loads the bundled {@code /data/fingerprints.json} classpath resource on startup and reload. */
public class JsonFingerprintRepository implements FingerprintRepository {
    private static final Logger LOGGER = Logger.getLogger(JsonFingerprintRepository.class.getName());
    private volatile List<FingerprintDefinition> definitions = List.of();

    public JsonFingerprintRepository() { reload(); }

    @Override public synchronized void reload() {
        try (var stream = getClass().getResourceAsStream("/data/fingerprints.json")) {
            if (stream == null) throw new IllegalStateException("Fingerprint resource is missing");
            List<FingerprintDefinition> loaded = new Gson().fromJson(
                    new InputStreamReader(stream, StandardCharsets.UTF_8), new TypeToken<List<FingerprintDefinition>>() { }.getType());
            definitions = loaded == null ? List.of() : loaded.stream()
                    .filter(d -> d.getTechnology() != null && d.getType() != null && !d.getRules().isEmpty()).toList();
            LOGGER.info(() -> "Loaded technology fingerprints: " + definitions.size());
        } catch (Exception ex) {
            LOGGER.log(Level.WARNING, "Unable to load technology fingerprints", ex);
            definitions = List.of();
        }
    }

    @Override public List<FingerprintDefinition> getAll() { return definitions; }
}
