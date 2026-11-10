package com.vulnscope.repository;

import com.google.gson.Gson;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Loads the MITRE CWE-699 reference CSV and reviewed {@code cwe-mappings.json} registry,
 * enforcing mapping eligibility and preventing unreviewed or fabricated CWE classifications.
 */
public class CweMappingRepository {
    public static final String NOT_MAPPED = "CWE: Not Mapped";
    private static final String CWE_CSV_RESOURCE = "/data/cwe/699.csv";
    private static final String MAPPINGS_RESOURCE = "/data/cwe/cwe-mappings.json";
    private static final Pattern CWE_ID_PATTERN = Pattern.compile("^CWE-\\d+$");

    public enum MappingStatus { REVIEWED, NEEDS_REVIEW, UNMAPPED }

    public record CweCatalogEntry(String cweId, String name, String abstraction, String status) { }

    public static final class CweMappingRegistry {
        public int schemaVersion;
        public List<CweMappingEntry> mappings = List.of();
    }

    public static final class CweMappingEntry {
        public String findingId;
        public String cweId;
        public String cweName;
        public MappingStatus mappingStatus;
        public String confidence;
        public String justification;
        public List<String> evidenceRequirements = List.of();
        public List<String> limitations = List.of();
        public String mitreMappingLabel;
    }

    private final Map<String, CweCatalogEntry> catalog;
    private final Map<String, CweMappingEntry> mappings;

    public CweMappingRepository() {
        this(loadCatalog(CWE_CSV_RESOURCE), loadRegistry(MAPPINGS_RESOURCE));
    }

    CweMappingRepository(Map<String, CweCatalogEntry> catalog, CweMappingRegistry registry) {
        this.catalog = Collections.unmodifiableMap(new LinkedHashMap<>(catalog));
        Map<String, CweMappingEntry> map = new LinkedHashMap<>();
        if (registry != null && registry.mappings != null) {
            for (CweMappingEntry entry : registry.mappings) {
                if (entry != null && entry.findingId != null && !entry.findingId.isBlank()) {
                    map.put(entry.findingId, entry);
                }
            }
        }
        this.mappings = Collections.unmodifiableMap(map);
    }

    public Map<String, CweCatalogEntry> getCatalog() { return catalog; }
    public Map<String, CweMappingEntry> getMappings() { return mappings; }
    public Optional<CweMappingEntry> findMapping(String findingId) {
        return findingId == null ? Optional.empty() : Optional.ofNullable(mappings.get(findingId));
    }

    /** Returns an authoritative {@code CWE-XXX — Official Name} string or {@link #NOT_MAPPED}. */
    public String resolveDisplayCwe(String findingId) {
        Optional<CweMappingEntry> opt = findMapping(findingId);
        if (opt.isEmpty()) return NOT_MAPPED;
        CweMappingEntry entry = opt.get();
        if (entry.mappingStatus != MappingStatus.REVIEWED) return NOT_MAPPED;
        if ("LOW".equalsIgnoreCase(entry.confidence)) return NOT_MAPPED;
        if (!validateMapping(entry).isEmpty()) return NOT_MAPPED;
        return entry.cweId + " — " + entry.cweName;
    }

    /** Validates one mapping entry against CWE-699 catalog rules and MITRE mapping policy. */
    public List<String> validateMapping(CweMappingEntry entry) {
        List<String> errors = new ArrayList<>();
        if (entry == null) {
            errors.add("Mapping entry must not be null.");
            return errors;
        }
        if (entry.findingId == null || entry.findingId.isBlank()) errors.add("findingId is required.");
        if (entry.mappingStatus == null) errors.add("mappingStatus is required.");
        if (entry.justification == null || entry.justification.isBlank()) errors.add("justification is required.");

        if (entry.mappingStatus == MappingStatus.UNMAPPED) return errors;

        if (entry.cweId == null || !CWE_ID_PATTERN.matcher(entry.cweId).matches()) {
            errors.add("Invalid or missing cweId: " + entry.cweId);
            return errors;
        }
        if ("CWE-699".equals(entry.cweId)) {
            errors.add("CWE-699 is a View and cannot be used as a finding classification.");
        }
        if (entry.cweName == null || entry.cweName.isBlank()) {
            errors.add("cweName is required for mapped entry " + entry.cweId);
        }
        if (entry.mitreMappingLabel != null) {
            String upper = entry.mitreMappingLabel.trim().toUpperCase(Locale.ROOT);
            if ("DISCOURAGED".equals(upper) || "PROHIBITED".equals(upper)) {
                errors.add("MITRE mapping label " + upper + " is not permitted: " + entry.cweId);
            }
        }
        if (entry.mappingStatus == MappingStatus.REVIEWED && "LOW".equalsIgnoreCase(entry.confidence)) {
            errors.add("LOW confidence mapping cannot have status REVIEWED: " + entry.findingId);
        }

        CweCatalogEntry catalogEntry = catalog.get(entry.cweId);
        if (catalogEntry != null) {
            if ("View".equalsIgnoreCase(catalogEntry.abstraction()) || "Category".equalsIgnoreCase(catalogEntry.abstraction())) {
                errors.add(entry.cweId + " is a " + catalogEntry.abstraction() + " and cannot be mapped.");
            }
            if (entry.cweName != null && !catalogEntry.name().equals(entry.cweName)) {
                errors.add("cweName mismatch for " + entry.cweId + ": expected '" + catalogEntry.name() + "' but got '" + entry.cweName + "'");
            }
        }
        return errors;
    }

    private static CweMappingRegistry loadRegistry(String path) {
        try (InputStream in = CweMappingRepository.class.getResourceAsStream(path)) {
            if (in == null) throw new IllegalStateException("Missing CWE mapping registry: " + path);
            try (Reader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
                return new Gson().fromJson(reader, CweMappingRegistry.class);
            }
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to load CWE mapping registry: " + path, ex);
        }
    }

    private static Map<String, CweCatalogEntry> loadCatalog(String path) {
        Map<String, CweCatalogEntry> map = new LinkedHashMap<>();
        try (InputStream in = CweMappingRepository.class.getResourceAsStream(path)) {
            if (in == null) throw new IllegalStateException("Missing CWE catalog CSV: " + path);
            String csv = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            List<List<String>> rows = parseCsv(csv);
            for (int i = 1; i < rows.size(); i++) {
                List<String> cols = rows.get(i);
                if (cols.size() < 4) continue;
                String id = "CWE-" + cols.get(0).trim();
                map.put(id, new CweCatalogEntry(id, cols.get(1).trim(), cols.get(2).trim(), cols.get(3).trim()));
            }
            return map;
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to load CWE catalog CSV: " + path, ex);
        }
    }

    private static List<List<String>> parseCsv(String text) {
        List<List<String>> rows = new ArrayList<>();
        List<String> currentRow = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean inQuotes = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (inQuotes) {
                if (c == '"') {
                    if (i + 1 < text.length() && text.charAt(i + 1) == '"') {
                        field.append('"');
                        i++;
                    } else {
                        inQuotes = false;
                    }
                } else {
                    field.append(c);
                }
            } else {
                if (c == '"') {
                    inQuotes = true;
                } else if (c == ',') {
                    currentRow.add(field.toString());
                    field.setLength(0);
                } else if (c == '\r') {
                    // ignore CR
                } else if (c == '\n') {
                    currentRow.add(field.toString());
                    rows.add(currentRow);
                    currentRow = new ArrayList<>();
                    field.setLength(0);
                } else {
                    field.append(c);
                }
            }
        }
        if (field.length() > 0 || !currentRow.isEmpty()) {
            currentRow.add(field.toString());
            rows.add(currentRow);
        }
        return rows;
    }
}
