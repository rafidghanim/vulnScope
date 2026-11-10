package com.vulnscope.repository;

import com.vulnscope.model.VulnerabilityDefinition;
import java.util.List;

/** Parsed definition plus all validation errors produced before import. */
public record DefinitionValidationResult(boolean valid, VulnerabilityDefinition definition, List<String> errors) {
    public DefinitionValidationResult { errors = errors == null ? List.of() : List.copyOf(errors); }
}
