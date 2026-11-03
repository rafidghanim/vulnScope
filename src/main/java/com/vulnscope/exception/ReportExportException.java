package com.vulnscope.exception;

/** User-oriented wrapper for unsupported report formats or output I/O failure. */
public class ReportExportException extends Exception {
    public ReportExportException(String message, Throwable cause) { super(message, cause); }
}
