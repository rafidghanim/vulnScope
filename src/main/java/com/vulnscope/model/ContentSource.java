package com.vulnscope.model;

import java.net.URI;

/** Describes already-fetched content supplied to a passive matcher. */
/** Describes the URL and media classification supplied to a content-pattern matcher. */
public record ContentSource(URI url, ContentSourceType type, String contentType) { }
