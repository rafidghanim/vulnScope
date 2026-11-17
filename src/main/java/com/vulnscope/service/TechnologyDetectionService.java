package com.vulnscope.service;

import com.vulnscope.model.Technology;
import com.vulnscope.scanner.HttpScanData;
import com.vulnscope.scanner.TechnologyDetector;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Retained polymorphic coordinator for {@code TechnologyDetector} subclasses.
 * The current scan pipeline uses {@link FingerprintEngine} instead.
 */
public class TechnologyDetectionService {
    private final List<TechnologyDetector> detectors;

    public TechnologyDetectionService(List<TechnologyDetector> detectors) {
        this.detectors = List.copyOf(detectors);
    }

    public List<Technology> detect(HttpScanData data) {
        Map<String, Technology> merged = new LinkedHashMap<>();
        // Runtime polymorphism: every subclass supplies its own detect implementation.
        for (TechnologyDetector detector : detectors) {
            for (Technology technology : detector.detect(data)) {
                String key = technology.getName().toLowerCase(Locale.ROOT);
                merged.merge(key, technology, (existing, incoming) -> { existing.merge(incoming); return existing; });
            }
        }
        return new ArrayList<>(merged.values());
    }
}
