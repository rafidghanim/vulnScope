package com.vulnscope.scanner;

import com.vulnscope.model.ModuleCategory;
import com.vulnscope.repository.VulnerabilityRepository;
import com.vulnscope.service.DetectionEngine;

/** Runs definitions tagged {@code security-header} during configuration analysis. */
public class SecurityHeaderScanner extends DatasetScannerModule {
    public SecurityHeaderScanner(DetectionEngine engine, VulnerabilityRepository repository) {
        super("Security Headers", ModuleCategory.CONFIGURATION, "security-header", engine, repository);
    }
}
