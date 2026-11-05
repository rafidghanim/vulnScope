package com.vulnscope.model;

import com.vulnscope.auth.AuthConfig;
import java.util.Arrays;

/**
 * In-memory session state for scan policy and authentication configuration shared between
 * {@code SettingsController} and {@code ScanController}. Sensitive credential buffers remain
 * strictly in memory and are never persisted to disk.
 */
public class ScanSettingsState {
    private int maxPages = 30;
    private int maxDepth = 2;
    private int maxRequests = 100;
    private long requestDelayMillis = 100;
    private boolean sameOriginOnly = true;

    private boolean autoDiscoveryEnabled = true;
    private boolean authRequired = false;
    private boolean autoRegisterEnabled = true;
    private String lastTargetUrl = "";
    private String loginUrl = "";
    private String protectedProbeUrl = "";
    private String usernameFieldOverride = "";
    private String passwordFieldOverride = "";
    private String successIndicator = "";
    private String username = "";
    private char[] password = new char[0];

    public int getMaxPages() { return maxPages; }
    public void setMaxPages(int maxPages) { this.maxPages = maxPages > 0 ? maxPages : 30; }
    public int getMaxDepth() { return maxDepth; }
    public void setMaxDepth(int maxDepth) { this.maxDepth = maxDepth >= 0 ? maxDepth : 2; }
    public int getMaxRequests() { return maxRequests; }
    public void setMaxRequests(int maxRequests) { this.maxRequests = maxRequests > 0 ? maxRequests : 100; }
    public long getRequestDelayMillis() { return requestDelayMillis; }
    public void setRequestDelayMillis(long requestDelayMillis) { this.requestDelayMillis = Math.max(0, requestDelayMillis); }
    public boolean isSameOriginOnly() { return sameOriginOnly; }
    public void setSameOriginOnly(boolean sameOriginOnly) { this.sameOriginOnly = sameOriginOnly; }

    public boolean isAutoDiscoveryEnabled() { return autoDiscoveryEnabled; }
    public void setAutoDiscoveryEnabled(boolean autoDiscoveryEnabled) { this.autoDiscoveryEnabled = autoDiscoveryEnabled; }
    public boolean isAuthRequired() { return authRequired; }
    public void setAuthRequired(boolean authRequired) { this.authRequired = authRequired; }
    public boolean isAutoRegisterEnabled() { return autoRegisterEnabled; }
    public void setAutoRegisterEnabled(boolean autoRegisterEnabled) { this.autoRegisterEnabled = autoRegisterEnabled; }
    public String getLastTargetUrl() { return lastTargetUrl; }
    public void setLastTargetUrl(String lastTargetUrl) { this.lastTargetUrl = lastTargetUrl == null ? "" : lastTargetUrl.trim(); }
    public String getLoginUrl() { return loginUrl; }
    public void setLoginUrl(String loginUrl) { this.loginUrl = loginUrl == null ? "" : loginUrl.trim(); }
    public String getProtectedProbeUrl() { return protectedProbeUrl; }
    public void setProtectedProbeUrl(String protectedProbeUrl) { this.protectedProbeUrl = protectedProbeUrl == null ? "" : protectedProbeUrl.trim(); }
    public String getUsernameFieldOverride() { return usernameFieldOverride; }
    public void setUsernameFieldOverride(String usernameFieldOverride) { this.usernameFieldOverride = usernameFieldOverride == null ? "" : usernameFieldOverride.trim(); }
    public String getPasswordFieldOverride() { return passwordFieldOverride; }
    public void setPasswordFieldOverride(String passwordFieldOverride) { this.passwordFieldOverride = passwordFieldOverride == null ? "" : passwordFieldOverride.trim(); }
    public String getSuccessIndicator() { return successIndicator; }
    public void setSuccessIndicator(String successIndicator) { this.successIndicator = successIndicator == null ? "" : successIndicator.trim(); }
    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username == null ? "" : username; }
    public char[] getPassword() { return password == null ? new char[0] : Arrays.copyOf(password, password.length); }
    public void setPassword(char[] password) {
        clearPasswordArray();
        this.password = password == null ? new char[0] : Arrays.copyOf(password, password.length);
    }

    public boolean hasCredentials() {
        return username != null && !username.isBlank() && password != null && password.length > 0;
    }

    public ScanPolicy toScanPolicy(boolean safePostVerification) {
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setSafePostVerification(safePostVerification);
        policy.setMaxPages(maxPages);
        policy.setMaxDepth(maxDepth);
        policy.setMaxRequests(maxRequests);
        policy.setRequestDelayMillis(requestDelayMillis);
        policy.setSameOriginOnly(sameOriginOnly);
        return policy;
    }

    public AuthConfig toScanAuthConfig() {
        if (!autoDiscoveryEnabled && !authRequired) {
            return null;
        }
        AuthConfig cfg = toAuthConfigBase();
        cfg.setAutoDiscoveryEnabled(autoDiscoveryEnabled);
        cfg.setAutoRegisterEnabled(autoRegisterEnabled);
        cfg.setEnabled(authRequired || hasCredentials());
        return cfg;
    }

    public AuthConfig toAuthTestConfig() {
        AuthConfig cfg = toAuthConfigBase();
        cfg.setEnabled(true);
        cfg.setAutoDiscoveryEnabled(autoDiscoveryEnabled);
        return cfg;
    }

    private AuthConfig toAuthConfigBase() {
        AuthConfig cfg = new AuthConfig();
        cfg.setMethod(AuthMethod.HTML_FORM);
        cfg.setLoginUrl(blankToNull(loginUrl));
        cfg.setUsername(username);
        cfg.setPassword(getPassword());
        cfg.setUsernameFieldOverride(blankToNull(usernameFieldOverride));
        cfg.setPasswordFieldOverride(blankToNull(passwordFieldOverride));
        cfg.setProtectedProbeUrl(blankToNull(protectedProbeUrl));
        cfg.setSuccessIndicator(blankToNull(successIndicator));
        return cfg;
    }

    public void clearSecrets() {
        clearPasswordArray();
        username = "";
    }

    private void clearPasswordArray() {
        if (this.password != null) {
            Arrays.fill(this.password, '\0');
            this.password = new char[0];
        }
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
