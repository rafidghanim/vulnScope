package com.vulnscope.auth;

import com.vulnscope.model.AuthMethod;
import java.util.Arrays;
import java.util.UUID;

/**
 * Transient in-memory authentication configuration for a single scan or auth test.
 *
 * <p>Credentials are held in memory only for the duration of the scan and wiped via
 * {@link #clearSecrets()}. This class must never be serialized into {@code ScanResult},
 * history files, logs, or exported reports.</p>
 */
public class AuthConfig {
    private boolean enabled;
    private boolean autoDiscoveryEnabled = true;
    private boolean autoRegisterEnabled = true;
    private String profileId = "auth-" + UUID.randomUUID().toString().substring(0, 8);
    private String roleLabel;
    private AuthMethod method = AuthMethod.HTML_FORM;
    private String loginUrl;
    private String username;
    private char[] password = new char[0];
    private String usernameFieldOverride;
    private String passwordFieldOverride;
    private String submitFieldOverride;
    private String protectedProbeUrl;
    private String successIndicator;
    private String failureIndicator;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public boolean isAutoDiscoveryEnabled() { return autoDiscoveryEnabled; }
    public void setAutoDiscoveryEnabled(boolean autoDiscoveryEnabled) { this.autoDiscoveryEnabled = autoDiscoveryEnabled; }
    public boolean isAutoRegisterEnabled() { return autoRegisterEnabled; }
    public void setAutoRegisterEnabled(boolean autoRegisterEnabled) { this.autoRegisterEnabled = autoRegisterEnabled; }
    public boolean hasCredentials() {
        return username != null && !username.isBlank() && password != null && password.length > 0;
    }
    public String getProfileId() { return profileId; }
    public void setProfileId(String profileId) { this.profileId = profileId; }
    public String getRoleLabel() { return roleLabel; }
    public void setRoleLabel(String roleLabel) { this.roleLabel = roleLabel; }
    public AuthMethod getMethod() { return method == null ? AuthMethod.NONE : method; }
    public void setMethod(AuthMethod method) { this.method = method == null ? AuthMethod.NONE : method; }
    public String getLoginUrl() { return loginUrl; }
    public void setLoginUrl(String loginUrl) { this.loginUrl = loginUrl; }
    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public char[] getPassword() {
        return password == null ? new char[0] : Arrays.copyOf(password, password.length);
    }

    public void setPassword(char[] password) {
        clearPasswordArray();
        this.password = password == null ? new char[0] : Arrays.copyOf(password, password.length);
    }

    public void setPassword(String password) {
        setPassword(password == null ? new char[0] : password.toCharArray());
    }

    public String getUsernameFieldOverride() { return usernameFieldOverride; }
    public void setUsernameFieldOverride(String usernameFieldOverride) { this.usernameFieldOverride = usernameFieldOverride; }
    public String getPasswordFieldOverride() { return passwordFieldOverride; }
    public void setPasswordFieldOverride(String passwordFieldOverride) { this.passwordFieldOverride = passwordFieldOverride; }
    public String getSubmitFieldOverride() { return submitFieldOverride; }
    public void setSubmitFieldOverride(String submitFieldOverride) { this.submitFieldOverride = submitFieldOverride; }
    public String getProtectedProbeUrl() { return protectedProbeUrl; }
    public void setProtectedProbeUrl(String protectedProbeUrl) { this.protectedProbeUrl = protectedProbeUrl; }
    public String getSuccessIndicator() { return successIndicator; }
    public void setSuccessIndicator(String successIndicator) { this.successIndicator = successIndicator; }
    public String getFailureIndicator() { return failureIndicator; }
    public void setFailureIndicator(String failureIndicator) { this.failureIndicator = failureIndicator; }

    /** Wipes sensitive credential buffers from memory. */
    public void clearSecrets() {
        clearPasswordArray();
        this.username = null;
    }

    private void clearPasswordArray() {
        if (this.password != null) {
            Arrays.fill(this.password, '\0');
            this.password = new char[0];
        }
    }

    @Override
    public String toString() {
        return "AuthConfig{enabled=" + enabled + ", profileId='" + profileId + "', method=" + method
                + ", loginUrl='" + loginUrl + "', password='[REDACTED]'}";
    }
}
