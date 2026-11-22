package com.vulnscope.reporting;

import com.vladsch.flexmark.ext.tables.TablesExtension;
import com.vladsch.flexmark.html.HtmlRenderer;
import com.vladsch.flexmark.parser.Parser;
import com.vladsch.flexmark.util.ast.Node;
import com.vladsch.flexmark.util.data.MutableDataSet;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;

/** Converts rendered assessment Markdown into styled, escaped XHTML with TOC links and PDF bookmarks. */
public class HtmlReportRenderer {
    private static final String STYLE_RESOURCE = "/report/styles/report-style.css";
    private static final String TOC_MARKER = "{{table_of_contents}}";
    private final Parser parser;
    private final HtmlRenderer renderer;

    public HtmlReportRenderer() {
        MutableDataSet options = new MutableDataSet();
        options.set(Parser.EXTENSIONS, List.of(TablesExtension.create()));
        options.set(HtmlRenderer.ESCAPE_HTML, true);
        options.set(HtmlRenderer.GENERATE_HEADER_ID, true);
        options.set(HtmlRenderer.RENDER_HEADER_ID, true);
        this.parser = Parser.builder(options).build();
        this.renderer = HtmlRenderer.builder(options).build();
    }

    public String render(String markdown) throws IOException {
        Node document = parser.parse(markdown == null ? "" : markdown);
        String bodyHtml = renderer.render(document);
        String css = loadCss();

        String rawHtml = "<!DOCTYPE html><html><head><meta charset=\"UTF-8\"/><title>VulnScope Assessment Report</title>"
                + "<style>" + css + "</style></head><body>" + bodyHtml + "</body></html>";

        Document jsoupDoc = Jsoup.parse(rawHtml);
        jsoupDoc.outputSettings().syntax(Document.OutputSettings.Syntax.xml).charset(StandardCharsets.UTF_8);

        List<Element> headings = jsoupDoc.select("h1[id], h2[id], h3[id]");
        injectTableOfContents(jsoupDoc, headings);
        injectPdfBookmarks(jsoupDoc, headings);
        return jsoupDoc.html();
    }

    private void injectTableOfContents(Document doc, List<Element> headings) {
        Element marker = doc.select("p").stream()
                .filter(p -> TOC_MARKER.equals(p.text().trim()))
                .findFirst().orElse(null);
        if (marker == null) return;

        Element toc = doc.createElement("div").addClass("toc");
        toc.appendElement("p").addClass("toc-title").text("Table of Contents");
        Element list = toc.appendElement("ul").addClass("toc-list");
        for (Element h : headings) {
            int level = Integer.parseInt(h.tagName().substring(1));
            Element item = list.appendElement("li").addClass("toc-level-" + level);
            item.appendElement("a").attr("href", "#" + h.id()).text(h.text());
        }
        marker.replaceWith(toc);
    }

    private void injectPdfBookmarks(Document doc, List<Element> headings) {
        if (headings.isEmpty()) return;
        Element bookmarks = doc.head().appendElement("bookmarks");
        Element currentH1 = null;
        Element currentH2 = null;

        for (Element h : headings) {
            int level = Integer.parseInt(h.tagName().substring(1));
            Element parent;
            if (level == 1) {
                parent = bookmarks;
            } else if (level == 2) {
                parent = currentH1 != null ? currentH1 : bookmarks;
            } else {
                parent = currentH2 != null ? currentH2 : (currentH1 != null ? currentH1 : bookmarks);
            }
            Element bm = parent.appendElement("bookmark")
                    .attr("name", h.text())
                    .attr("href", "#" + h.id());
            if (level == 1) {
                currentH1 = bm;
                currentH2 = null;
            } else if (level == 2) {
                currentH2 = bm;
            }
        }
    }

    private String loadCss() throws IOException {
        try (InputStream in = HtmlReportRenderer.class.getResourceAsStream(STYLE_RESOURCE)) {
            if (in == null) throw new IOException("Missing report stylesheet resource: " + STYLE_RESOURCE);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
