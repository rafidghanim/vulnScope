package com.vulnscope.repository;

import com.vulnscope.model.SecretPatternDefinition;
import java.util.List;

/** Repository boundary for enabled, validated, precompiled secret-pattern definitions. */
public interface SecretPatternRepository {
    /** Returns the current immutable list of enabled patterns. */
    List<SecretPatternDefinition> getPatterns();
    /** Reloads, validates, and compiles the configured pattern resource. */
    void reload();
    /** Reports entries rejected during the most recent reload. */
    int getFailedPatternCount();
}
