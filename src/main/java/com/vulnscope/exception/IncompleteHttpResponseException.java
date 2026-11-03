package com.vulnscope.exception;

import com.vulnscope.model.HttpResponseData;

/**
 * Scan failure thrown when an HTTP response ends prematurely before its declared Content-Length,
 * preserving the headers and bytes received prior to EOF without treating the response as complete.
 */
public class IncompleteHttpResponseException extends ScanException {
    private final HttpResponseData partialResponse;

    public IncompleteHttpResponseException(String message, Throwable cause, HttpResponseData partialResponse) {
        super(message, cause);
        this.partialResponse = partialResponse;
    }

    public HttpResponseData getPartialResponse() { return partialResponse; }
}
