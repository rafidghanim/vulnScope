package com.vulnscope.model;

/** Explicit state machine for authenticated scan lifecycle. */
public enum AuthState {
    NOT_CONFIGURED,
    DISCOVERING_FORM,
    CREDENTIALS_REQUIRED,
    AUTHENTICATING,
    AUTHENTICATED,
    MFA_REQUIRED,
    AUTHENTICATION_INTERVENTION_REQUIRED,
    AUTH_FAILED,
    SESSION_EXPIRED,
    UNSUPPORTED
}
