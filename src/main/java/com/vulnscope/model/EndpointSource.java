package com.vulnscope.model;

/** Evidence source through which an endpoint entered the discovery graph. */
public enum EndpointSource {
    TARGET, LINK, FORM, SCRIPT, STYLESHEET, SOURCE_MAP, REDIRECT, ROBOTS, SITEMAP, METADATA, SPA_ROUTE
}
