package com.vulnscope.scanner;

import com.vulnscope.model.ModuleCategory;
import com.vulnscope.repository.VulnerabilityRepository;
import com.vulnscope.service.DetectionEngine;

/** Runs passive definitions tagged {@code directory-listing}. */
public class DirectoryListingScanner extends DatasetScannerModule {
    public DirectoryListingScanner(DetectionEngine engine, VulnerabilityRepository repository) {
        super("Directory Listing", ModuleCategory.PASSIVE, "directory-listing", engine, repository);
    }
}
