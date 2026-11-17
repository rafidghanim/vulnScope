package com.vulnscope.service;

import com.vulnscope.model.ScanPhase;

/** Receives service-layer progress without introducing a JavaFX dependency. */
@FunctionalInterface
public interface ScanObserver {
    /** Publishes the current phase, normalized progress, request count, and HTML page count. */
    void onProgress(ScanPhase phase, double progress, int requestCount, int pagesCrawled);

    static ScanObserver none() { return (phase, progress, requests, pages) -> { }; }
}
