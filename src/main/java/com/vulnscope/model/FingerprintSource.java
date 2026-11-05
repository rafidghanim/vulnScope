package com.vulnscope.model;

/** Response fields from which the fingerprint engine can obtain candidate text. */
public enum FingerprintSource {
    HEADER, COOKIE, HTML, META_GENERATOR, SCRIPT, STYLESHEET, URL
}
