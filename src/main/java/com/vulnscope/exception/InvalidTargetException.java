package com.vulnscope.exception;

/** User-correctable failure raised when a target is not a valid HTTP(S) URL. */
public class InvalidTargetException extends Exception {
    public InvalidTargetException(String message) { super(message); }
}
