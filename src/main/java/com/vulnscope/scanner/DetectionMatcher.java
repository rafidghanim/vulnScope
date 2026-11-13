package com.vulnscope.scanner;

import com.vulnscope.model.DetectionResult;
import com.vulnscope.model.DetectionType;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.VulnerabilityDefinition;

/** Strategy for evaluating one supported vulnerability detection type against a scan context. */
public interface DetectionMatcher {
    /** Indicates whether this strategy owns the supplied detection type. */
    boolean supports(DetectionType type);
    /** Returns a sanitized match result; it does not create or persist a {@code Finding}. */
    DetectionResult evaluate(VulnerabilityDefinition definition, ScanContext context);
}
