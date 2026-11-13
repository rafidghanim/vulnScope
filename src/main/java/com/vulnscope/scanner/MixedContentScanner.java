package com.vulnscope.scanner;

import com.vulnscope.model.ModuleCategory;
import com.vulnscope.repository.VulnerabilityRepository;
import com.vulnscope.service.DetectionEngine;

/** Runs passive definitions tagged {@code mixed-content}. */
public class MixedContentScanner extends DatasetScannerModule {
    public MixedContentScanner(DetectionEngine engine, VulnerabilityRepository repository) {
        super("Mixed Content", ModuleCategory.PASSIVE, "mixed-content", engine, repository);
    }
}
