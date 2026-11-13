package com.vulnscope.scanner;

import com.vulnscope.model.ModuleCategory;
import com.vulnscope.repository.VulnerabilityRepository;
import com.vulnscope.service.DetectionEngine;

/** Runs passive definitions tagged {@code source-comment}. */
public class SourceCommentScanner extends DatasetScannerModule {
    public SourceCommentScanner(DetectionEngine engine, VulnerabilityRepository repository) {
        super("Source Comment Analysis", ModuleCategory.PASSIVE, "source-comment", engine, repository);
    }
}
