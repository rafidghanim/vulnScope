package com.vulnscope.scanner;

import com.vulnscope.model.ModuleCategory;
import com.vulnscope.repository.VulnerabilityRepository;
import com.vulnscope.service.DetectionEngine;

/** Runs definitions tagged {@code safe-active}; it never emits destructive HTTP methods itself. */
public class SafeHttpScanner extends DatasetScannerModule {
    public SafeHttpScanner(DetectionEngine engine, VulnerabilityRepository repository) {
        super("Safe HTTP Checks", ModuleCategory.SAFE_ACTIVE, "safe-active", engine, repository);
    }
}
