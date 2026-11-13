package com.vulnscope.scanner;

import com.vulnscope.model.ModuleCategory;
import com.vulnscope.repository.VulnerabilityRepository;
import com.vulnscope.service.DetectionEngine;

/** Runs passive definitions tagged {@code information-disclosure}. */
public class InformationDisclosureScanner extends DatasetScannerModule {
    public InformationDisclosureScanner(DetectionEngine engine, VulnerabilityRepository repository) {
        super("Information Disclosure", ModuleCategory.PASSIVE, "information-disclosure", engine, repository);
    }
}
