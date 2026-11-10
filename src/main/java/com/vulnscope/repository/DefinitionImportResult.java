package com.vulnscope.repository;

import java.nio.file.Path;
import java.util.List;

/** Outcome of copying a validated vulnerability definition into the user dataset. */
public record DefinitionImportResult(boolean successful, Path destination, List<String> errors) {
    public DefinitionImportResult { errors = errors == null ? List.of() : List.copyOf(errors); }
}
