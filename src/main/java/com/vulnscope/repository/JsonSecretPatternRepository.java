package com.vulnscope.repository;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.vulnscope.model.SecretPatternDefinition;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Loads, validates, and compiles secret patterns exactly once per reload.
 *
 * <p>Malformed shapes, regexes, duplicate IDs, and invalid capture-group indexes disable only
 * the affected entry. Disabled definitions are valid but omitted from the published list.</p>
 */
public class JsonSecretPatternRepository implements SecretPatternRepository {
    private static final Logger LOGGER = Logger.getLogger(JsonSecretPatternRepository.class.getName());
    private volatile List<SecretPatternDefinition> patterns = List.of();
    private volatile int failedPatternCount;
    private final String resourcePath;

    public JsonSecretPatternRepository() { this("/data/patterns/secrets.json"); }
    public JsonSecretPatternRepository(String resourcePath) {
        this.resourcePath = resourcePath;
        reload();
    }

    @Override public synchronized void reload() {
        List<SecretPatternDefinition> valid = new ArrayList<>();
        Set<String> identifiers = new HashSet<>();
        int failures = 0;
        try (var stream = getClass().getResourceAsStream(resourcePath)) {
            if (stream == null) throw new IllegalStateException("Secret pattern dataset is missing");
            JsonObject document = JsonParser.parseReader(new InputStreamReader(stream, StandardCharsets.UTF_8)).getAsJsonObject();
            if (!document.has("schemaVersion") || !document.get("schemaVersion").isJsonPrimitive()
                    || document.get("schemaVersion").getAsInt() != 1) throw new IllegalStateException("Unsupported or missing secret pattern schemaVersion");
            if (!document.has("patterns") || !document.get("patterns").isJsonArray()) throw new IllegalStateException("Secret pattern list is missing");
            Gson gson = new Gson();
            for (JsonElement element : document.getAsJsonArray("patterns")) {
                SecretPatternDefinition definition = null;
                String error;
                try {
                    error = validateJsonShape(element);
                    if (error == null) {
                        definition = gson.fromJson(element, SecretPatternDefinition.class);
                        error = validateAndCompile(definition, identifiers);
                    }
                } catch (RuntimeException ex) {
                    error = "invalid field value";
                }
                if (error != null) {
                    failures++;
                    String patternId = safePatternId(element, definition);
                    LOGGER.warning("Pattern " + patternId + " disabled: " + error);
                } else if (definition.isEnabled()) {
                    valid.add(definition);
                }
            }
        } catch (Exception ex) {
            failures++;
            LOGGER.log(Level.WARNING, "Unable to load secret pattern dataset", ex);
        }
        patterns = List.copyOf(valid);
        failedPatternCount = failures;
        LOGGER.info(() -> "Loaded secret patterns: " + patterns.size() + ", failed patterns: " + failedPatternCount);
    }

    private String validateJsonShape(JsonElement element) {
        if (element == null || !element.isJsonObject()) return "definition must be a JSON object";
        JsonObject object = element.getAsJsonObject();
        for (String field : List.of("id", "name", "category", "severity", "regex")) {
            if (!object.has(field) || !object.get(field).isJsonPrimitive() || !object.get(field).getAsJsonPrimitive().isString())
                return field + " must be a string";
        }
        for (String field : List.of("identifierGroup", "secretGroup")) {
            if (!object.has(field) || !object.get(field).isJsonPrimitive() || !object.get(field).getAsJsonPrimitive().isNumber())
                return field + " must be an integer";
        }
        if (!object.has("enabled") || !object.get("enabled").isJsonPrimitive() || !object.get("enabled").getAsJsonPrimitive().isBoolean())
            return "enabled must be a boolean";
        return null;
    }

    private String safePatternId(JsonElement element, SecretPatternDefinition definition) {
        if (definition != null && definition.getId() != null && !definition.getId().isBlank()) return definition.getId();
        if (element != null && element.isJsonObject() && element.getAsJsonObject().has("id")
                && element.getAsJsonObject().get("id").isJsonPrimitive()) return element.getAsJsonObject().get("id").getAsString();
        return "<missing-id>";
    }

    private String validateAndCompile(SecretPatternDefinition definition, Set<String> identifiers) {
        if (definition == null) return "definition is empty";
        if (blank(definition.getId())) return "id is required";
        if (!identifiers.add(definition.getId())) return "duplicate pattern id";
        if (blank(definition.getName()) || blank(definition.getCategory())) return "name and category are required";
        if (definition.getSeverity() == null) return "severity is required";
        if (blank(definition.getRegex())) return "regex is required";
        try {
            Pattern compiled = Pattern.compile(definition.getRegex());
            int groups = compiled.matcher("").groupCount();
            if (definition.getSecretGroup() < 1 || definition.getSecretGroup() > groups)
                return "secretGroup " + definition.getSecretGroup() + " does not exist";
            if (definition.getIdentifierGroup() < 0 || definition.getIdentifierGroup() > groups)
                return "identifierGroup " + definition.getIdentifierGroup() + " does not exist";
            definition.setCompiledPattern(compiled);
            return null;
        } catch (PatternSyntaxException ex) {
            return "invalid regex: " + ex.getDescription();
        }
    }

    private boolean blank(String value) { return value == null || value.isBlank(); }
    @Override public List<SecretPatternDefinition> getPatterns() { return patterns; }
    @Override public int getFailedPatternCount() { return failedPatternCount; }
}
