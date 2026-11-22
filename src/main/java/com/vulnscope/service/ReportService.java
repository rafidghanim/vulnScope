// TODO(rafid): verify report export error propagation
package com.vulnscope.service;

import com.vulnscope.exception.ReportExportException;
import com.vulnscope.model.ScanResult;
import com.vulnscope.reporting.MarkdownReportExporter;
import com.vulnscope.reporting.PdfReportExporter;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;

/** Selects the TXT, JSON, Markdown, or PDF export strategy from the output filename extension. */
public class ReportService {
    private final Map<String, Exportable> exporters = Map.of(
            "txt", new TextReportExporter(),
            "json", new JsonReportExporter(),
            "md", new MarkdownReportExporter(),
            "pdf", new PdfReportExporter()
    );

    /** Exports one scan result or raises a user-oriented report exception. */
    public void export(ScanResult result, Path output) throws ReportExportException {
        String filename = output.getFileName().toString();
        int dot = filename.lastIndexOf('.');
        String extension = dot < 0 ? "txt" : filename.substring(dot + 1).toLowerCase(Locale.ROOT);
        Exportable exporter = exporters.get(extension);
        if (exporter == null) throw new ReportExportException("Unsupported report format: " + extension, null);
        try { exporter.export(result, output); }
        catch (IOException ex) { throw new ReportExportException("The report could not be written to the selected file.", ex); }
    }
}
