package com.vulnscope.exception;

/** Readable scan failure produced by HTTP, crawl, cancellation, or response handling. */
public class ScanException extends Exception {
    public ScanException(String message) { super(message); }
    public ScanException(String message, Throwable cause) { super(message, cause); }
}
