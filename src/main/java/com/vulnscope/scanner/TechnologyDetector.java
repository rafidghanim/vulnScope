package com.vulnscope.scanner;

import com.vulnscope.model.Technology;
import java.util.List;

/**
 * Base abstraction for the retained object-oriented passive detector family.
 *
 * <p>The current {@code ScanEngine} uses the data-driven {@code FingerprintEngine}; these
 * subclasses remain supported by {@code TechnologyDetectionService} and its tests.</p>
 */
public abstract class TechnologyDetector {
    private final String detectorName;

    protected TechnologyDetector(String detectorName) { this.detectorName = detectorName; }
    public String getDetectorName() { return detectorName; }
    /** Detects zero or more observations from a legacy HTTP snapshot. */
    public abstract List<Technology> detect(HttpScanData data);
}
