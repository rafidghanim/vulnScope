package com.vulnscope.scanner;

import com.vulnscope.model.Finding;
import com.vulnscope.model.ModuleCategory;
import com.vulnscope.model.ScanContext;
import com.vulnscope.repository.VulnerabilityRepository;
import com.vulnscope.service.DetectionEngine;
import java.util.List;

/**
 * Base module that selects definitions by tag and delegates evaluation to {@code DetectionEngine}.
 * Concrete subclasses configure name, phase, and tag rather than duplicating repository logic.
 */
public abstract class DatasetScannerModule implements ScannerModule {
    private final String name;
    private final ModuleCategory category;
    private final String definitionTag;
    private final DetectionEngine detectionEngine;
    private final VulnerabilityRepository repository;

    protected DatasetScannerModule(String name, ModuleCategory category, String definitionTag,
                                   DetectionEngine detectionEngine, VulnerabilityRepository repository) {
        this.name = name;
        this.category = category;
        this.definitionTag = definitionTag;
        this.detectionEngine = detectionEngine;
        this.repository = repository;
    }

    @Override public String getName() { return name; }
    @Override public ModuleCategory getCategory() { return category; }
    @Override public List<Finding> scan(ScanContext context) { return detectionEngine.evaluate(repository.findByTag(definitionTag), context); }
}
