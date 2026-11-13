package com.vulnscope.scanner;

import com.vulnscope.model.ModuleCategory;
import com.vulnscope.repository.VulnerabilityRepository;
import com.vulnscope.service.DetectionEngine;

/** Runs passive definitions tagged {@code error-disclosure}. */
public class ErrorDisclosureScanner extends DatasetScannerModule {
    public ErrorDisclosureScanner(DetectionEngine engine, VulnerabilityRepository repository) {
        super("Error Disclosure", ModuleCategory.PASSIVE, "error-disclosure", engine, repository);
    }
}
