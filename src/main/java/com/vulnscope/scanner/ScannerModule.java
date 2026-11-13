package com.vulnscope.scanner;

import com.vulnscope.model.Finding;
import com.vulnscope.model.ModuleCategory;
import com.vulnscope.model.ScanContext;
import java.util.List;

/**
 * Strategy contract for an analysis module in the scan pipeline.
 *
 * <p>Modules inspect an existing {@link ScanContext} and return evidence-bearing findings. They
 * must honor cancellation where long-running, avoid direct JavaFX dependencies, and must not
 * perform unrestricted fetching or exploit a target.</p>
 */
public interface ScannerModule {
    /** Human-readable module name used in logs. */
    String getName();
    /** Pipeline category that determines when the module executes. */
    ModuleCategory getCategory();
    /** Returns a non-null reason if this module should be skipped for {@code context}. */
    default String skipReason(ScanContext context) { return null; }
    /** Analyzes one scan context and returns zero or more potential findings. */
    List<Finding> scan(ScanContext context);
}
