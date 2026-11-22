package com.vulnscope.service;

import com.vulnscope.model.ScanResult;
import java.io.IOException;
import java.nio.file.Path;

/** Strategy contract for serializing one completed, already-sanitized scan result. */
public interface Exportable {
    /** Writes the result to the selected output path. */
    void export(ScanResult result, Path output) throws IOException;
}
