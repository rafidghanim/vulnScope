package com.vulnscope.model;

/** Encapsulates the validated target URL recorded with a scan. */
public class ScanTarget {
    private String url;

    public ScanTarget() { }

    public ScanTarget(String url) {
        this.url = url;
    }

    public String getUrl() { return url; }
    public void setUrl(String url) { this.url = url; }
}
