package com.vulnscope.service;

import static org.junit.jupiter.api.Assertions.*;

import com.vulnscope.model.EndpointSource;
import com.vulnscope.model.HttpResponseData;
import java.net.URI;
import org.junit.jupiter.api.Test;

class HtmlAnalysisServiceTest {
    @Test void discoversScriptsAndExplicitlyLinkedSourceMapsWithoutExecutingContent() {
        HttpResponseData response = new HttpResponseData();
        response.setUrl(URI.create("https://test.local/"));
        response.setContentType("text/html");
        response.setBody("<script src='/assets/app.js'></script><link href='/assets/app.js.map'>");

        var endpoints = new HtmlAnalysisService().analyze(response, 1).getEndpoints();
        assertTrue(endpoints.stream().anyMatch(endpoint -> endpoint.getSource() == EndpointSource.SCRIPT
                && endpoint.getUri().getPath().equals("/assets/app.js")));
        assertTrue(endpoints.stream().anyMatch(endpoint -> endpoint.getSource() == EndpointSource.SOURCE_MAP
                && endpoint.getUri().getPath().equals("/assets/app.js.map")));
    }
}
