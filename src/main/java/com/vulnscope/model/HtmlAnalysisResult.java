package com.vulnscope.model;

import java.util.ArrayList;
import java.util.List;

/** Collection of title, endpoints, forms, and comments extracted from one HTML response. */
public class HtmlAnalysisResult {
    private String title;
    private final List<Endpoint> endpoints = new ArrayList<>();
    private final List<FormInfo> forms = new ArrayList<>();
    private final List<String> comments = new ArrayList<>();

    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public List<Endpoint> getEndpoints() { return endpoints; }
    public List<FormInfo> getForms() { return forms; }
    public List<String> getComments() { return comments; }
}
