package com.vulnscope.service;

/** Request/page counters returned after bounded endpoint discovery. */
public record CrawlResult(int requestCount, int pagesCrawled) { }
