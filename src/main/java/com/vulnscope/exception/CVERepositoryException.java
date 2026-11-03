package com.vulnscope.exception;

/** Indicates that the retained legacy local CVE resource could not be initialized. */
public class CVERepositoryException extends RuntimeException {
    public CVERepositoryException(String message, Throwable cause) { super(message, cause); }
}
