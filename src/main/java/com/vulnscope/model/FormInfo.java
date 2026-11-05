package com.vulnscope.model;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;

/** Static form discovery metadata; forms are only submitted when safe POST verification is explicitly enabled. */
public class FormInfo {
    private URI sourcePage;
    private URI action;
    private String method;
    private String enctype = "application/x-www-form-urlencoded";
    private Map<String, String> inputs = new LinkedHashMap<>();
    private Map<String, String> defaultValues = new LinkedHashMap<>();

    public URI getSourcePage() { return sourcePage; }
    public void setSourcePage(URI sourcePage) { this.sourcePage = sourcePage; }
    public URI getAction() { return action; }
    public void setAction(URI action) { this.action = action; }
    public String getMethod() { return method; }
    public void setMethod(String method) { this.method = method; }
    public String getEnctype() { return enctype == null || enctype.isBlank() ? "application/x-www-form-urlencoded" : enctype; }
    public void setEnctype(String enctype) { this.enctype = enctype; }
    public Map<String, String> getInputs() { return inputs == null ? Map.of() : inputs; }
    public void setInputs(Map<String, String> inputs) { this.inputs = inputs == null ? new LinkedHashMap<>() : new LinkedHashMap<>(inputs); }
    public Map<String, String> getDefaultValues() { return defaultValues == null ? Map.of() : defaultValues; }
    public void setDefaultValues(Map<String, String> defaultValues) { this.defaultValues = defaultValues == null ? new LinkedHashMap<>() : new LinkedHashMap<>(defaultValues); }
}
