package com.vulnscope.reporting;

import com.openhtmltopdf.pdfboxout.PdfRendererBuilder;
import com.vulnscope.model.ScanResult;
import com.vulnscope.service.Exportable;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;

/** Exports a {@link ScanResult} to a styled PDF report via Markdown and XHTML conversion. */
public class PdfReportExporter implements Exportable {
    private final ReportDataBuilder dataBuilder = new ReportDataBuilder();
    private final MarkdownReportRenderer markdownRenderer = new MarkdownReportRenderer();
    private final HtmlReportRenderer htmlRenderer = new HtmlReportRenderer();

    @Override
    public void export(ScanResult result, Path output) throws IOException {
        ReportData data = dataBuilder.build(result);
        String markdown = markdownRenderer.render(data, true);
        String xhtml = htmlRenderer.render(markdown);
        if (output.getParent() != null) Files.createDirectories(output.getParent());
        try (OutputStream out = Files.newOutputStream(output)) {
            PdfRendererBuilder builder = new PdfRendererBuilder();
            builder.useFastMode();
            builder.withHtmlContent(xhtml, null);
            builder.toStream(out);
            builder.run();
        } catch (Exception ex) {
            if (ex instanceof IOException io) throw io;
            throw new IOException("Failed to generate PDF report.", ex);
        }
    }
}
