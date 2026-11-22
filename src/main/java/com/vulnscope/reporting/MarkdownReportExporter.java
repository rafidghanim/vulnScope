package com.vulnscope.reporting;

import com.vulnscope.model.ScanResult;
import com.vulnscope.service.Exportable;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Exports a {@link ScanResult} to a structured Markdown assessment report. */
public class MarkdownReportExporter implements Exportable {
    private final ReportDataBuilder dataBuilder = new ReportDataBuilder();
    private final MarkdownReportRenderer markdownRenderer = new MarkdownReportRenderer();

    @Override
    public void export(ScanResult result, Path output) throws IOException {
        ReportData data = dataBuilder.build(result);
        String markdown = markdownRenderer.render(data);
        if (output.getParent() != null) Files.createDirectories(output.getParent());
        Files.writeString(output, markdown, StandardCharsets.UTF_8);
    }
}
