package com.vulnscope.repository;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import com.vulnscope.exception.CVERepositoryException;
import com.vulnscope.model.Vulnerability;
import java.io.IOException;
import java.io.InputStreamReader;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.util.List;

/** Read-only local repository that can later be replaced by an API-backed implementation. */
public class CVERepository {
    private final List<Vulnerability> vulnerabilities;

    public CVERepository() {
        try (var stream = CVERepository.class.getResourceAsStream("/data/cves.json")) {
            if (stream == null) throw new IOException("Resource /data/cves.json is missing");
            Type type = new TypeToken<List<Vulnerability>>() { }.getType();
            List<Vulnerability> loaded = new Gson().fromJson(new InputStreamReader(stream, StandardCharsets.UTF_8), type);
            vulnerabilities = loaded == null ? List.of() : List.copyOf(loaded);
        } catch (IOException | RuntimeException ex) {
            throw new CVERepositoryException("Unable to load the local CVE database.", ex);
        }
    }

    public List<Vulnerability> findByProduct(String product) {
        return vulnerabilities.stream().filter(v -> normalize(v.getProduct()).equals(normalize(product))).toList();
    }

    public List<Vulnerability> findAll() { return vulnerabilities; }

    private String normalize(String value) {
        return value == null ? "" : value.toLowerCase().replaceAll("[^a-z0-9]", "");
    }
}
