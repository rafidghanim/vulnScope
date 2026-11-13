package com.vulnscope.scanner;

import com.vulnscope.model.ModuleCategory;
import com.vulnscope.repository.VulnerabilityRepository;
import com.vulnscope.service.DetectionEngine;

/** Runs definitions tagged {@code cookie-security} during configuration analysis. */
public class CookieSecurityScanner extends DatasetScannerModule {
    public CookieSecurityScanner(DetectionEngine engine, VulnerabilityRepository repository) {
        super("Cookie Security", ModuleCategory.CONFIGURATION, "cookie-security", engine, repository);
    }
}
