package com.vulnscope.model;

/** Strategy identifiers supported by the vulnerability definition engine. */
public enum DetectionType {
    TECHNOLOGY_VERSION,
    HEADER_PRESENT,
    HEADER_MISSING,
    HEADER_VALUE,
    COOKIE_ATTRIBUTE,
    HTML_PATTERN,
    HTTP_STATUS,
    ENDPOINT_PRESENT,
    TLS_CONFIGURATION,
    COMPOSITE
}
