package com.vulnscope.service;

import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointSource;
import com.vulnscope.model.FormInfo;
import com.vulnscope.model.HtmlAnalysisResult;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.util.UrlNormalizer;
import java.net.URI;
import java.util.LinkedHashMap;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Comment;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Node;

/**
 * Parses static HTML into title, endpoint, form/input, and comment observations.
 * Scripts are never executed and forms are never submitted.
 */
public class HtmlAnalysisService {
    /** Analyzes one response and assigns the supplied crawl depth to discovered endpoints. */
    public HtmlAnalysisResult analyze(HttpResponseData response, int depth) {
        HtmlAnalysisResult result = new HtmlAnalysisResult();
        if (response == null || response.getBody().isBlank()) return result;
        Document document = Jsoup.parse(response.getBody(), response.getUrl().toString());
        result.setTitle(document.title());
        document.select("a[href]").forEach(element -> addEndpoint(result, response.getUrl(), element.attr("href"), "GET", depth, EndpointSource.LINK));
        document.select("script[src]").forEach(element -> addEndpoint(result, response.getUrl(), element.attr("src"), "GET", depth, EndpointSource.SCRIPT));
        document.select("link[href]").forEach(element -> addEndpoint(result, response.getUrl(), element.attr("href"), "GET", depth, EndpointSource.STYLESHEET));
        document.select("form").forEach(form -> {
            URI action = UrlNormalizer.resolve(response.getUrl(), form.hasAttr("action") ? form.attr("action") : response.getUrl().toString());
            if (action == null) return;
            String method = form.attr("method").isBlank() ? "GET" : form.attr("method").toUpperCase();
            String enctype = form.attr("enctype").isBlank() ? "application/x-www-form-urlencoded" : form.attr("enctype").trim();
            FormInfo info = new FormInfo();
            info.setSourcePage(response.getUrl());
            info.setAction(action);
            info.setMethod(method);
            info.setEnctype(enctype);
            LinkedHashMap<String, String> inputs = new LinkedHashMap<>();
            LinkedHashMap<String, String> defaults = new LinkedHashMap<>();
            form.select("input[name],select[name],textarea[name]").forEach(input -> {
                String name = input.attr("name");
                inputs.put(name, input.tagName().equals("input") ? input.attr("type") : input.tagName());
                String val = input.tagName().equals("select")
                        ? input.select("option[selected],option").stream().findFirst().map(o -> o.hasAttr("value") ? o.attr("value") : o.text()).orElse("")
                        : input.val();
                defaults.put(name, val == null ? "" : val);
            });
            info.setInputs(inputs);
            info.setDefaultValues(defaults);
            result.getForms().add(info);
            Endpoint endpoint = new Endpoint(action, method, depth, EndpointSource.FORM, response.getUrl());
            endpoint.setParameters(inputs.keySet());
            result.getEndpoints().add(endpoint);
        });
        collectComments(document, result);
        return result;
    }

    private void addEndpoint(HtmlAnalysisResult result, URI source, String reference, String method, int depth, EndpointSource endpointSource) {
        if (endpointSource == EndpointSource.LINK && isHashRoute(reference)) {
            addSpaRouteEndpoint(result, source, reference, depth);
            return;
        }
        URI uri = UrlNormalizer.resolve(source, reference);
        if (uri == null) return;
        if (endpointSource == EndpointSource.STYLESHEET && uri.getPath() != null && uri.getPath().toLowerCase().endsWith(".map")) {
            endpointSource = EndpointSource.SOURCE_MAP;
        }
        Endpoint endpoint = new Endpoint(uri, method, depth, endpointSource, source);
        endpoint.setParameters(UrlNormalizer.queryParameters(uri));
        result.getEndpoints().add(endpoint);
    }

    private boolean isHashRoute(String reference) {
        if (reference == null) return false;
        String trimmed = reference.trim();
        return trimmed.contains("#/") || trimmed.contains("#!/");
    }

    private void addSpaRouteEndpoint(HtmlAnalysisResult result, URI source, String reference, int depth) {
        URI base = UrlNormalizer.resolve(source, reference);
        if (base == null) return;
        int hashIdx = reference.indexOf('#');
        String fragment = hashIdx >= 0 ? reference.substring(hashIdx + 1).trim() : "";
        if (fragment.startsWith("!")) fragment = fragment.substring(1);
        if (!fragment.startsWith("/")) return;
        try {
            URI spaUri = new URI(base.getScheme(), base.getAuthority(), base.getPath(), base.getQuery(), fragment);
            Endpoint endpoint = new Endpoint(spaUri, "GET", depth, EndpointSource.SPA_ROUTE, source);
            int qIdx = fragment.indexOf('?');
            if (qIdx >= 0 && qIdx + 1 < fragment.length()) {
                URI queryCarrier = new URI("http", "localhost", "/", fragment.substring(qIdx + 1), null);
                endpoint.setParameters(UrlNormalizer.queryParameters(queryCarrier));
            }
            result.getEndpoints().add(endpoint);
        } catch (java.net.URISyntaxException ignored) {
            // Ignore malformed client-side route fragments.
        }
    }

    private void collectComments(Node node, HtmlAnalysisResult result) {
        for (Node child : node.childNodes()) {
            if (child instanceof Comment comment) result.getComments().add(comment.getData());
            collectComments(child, result);
        }
    }
}
