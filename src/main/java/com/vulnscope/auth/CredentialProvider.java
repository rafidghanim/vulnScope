package com.vulnscope.auth;

import java.net.URI;
import java.util.Arrays;
import java.util.List;

/**
 * Memory-only callback for requesting user credentials asynchronously when automatic
 * authentication discovery finds a login requirement without pre-configured credentials.
 */
@FunctionalInterface
public interface CredentialProvider {

    CredentialPromptResult requestCredentials(CredentialPromptRequest request);

    record CredentialPromptRequest(URI targetUri, URI discoveredLoginUrl, List<String> discoveryEvidence) { }

    final class CredentialPromptResult {
        private final boolean supplied;
        private String username;
        private char[] password;

        public CredentialPromptResult(boolean supplied, String username, char[] password) {
            this.supplied = supplied;
            this.username = username;
            this.password = password == null ? new char[0] : Arrays.copyOf(password, password.length);
        }

        public static CredentialPromptResult skipped() {
            return new CredentialPromptResult(false, null, new char[0]);
        }

        public static CredentialPromptResult of(String username, char[] password) {
            return new CredentialPromptResult(true, username, password);
        }

        public boolean isSupplied() { return supplied; }
        public String getUsername() { return username; }
        public char[] getPassword() { return password == null ? new char[0] : Arrays.copyOf(password, password.length); }

        public void clear() {
            if (password != null) {
                Arrays.fill(password, '\0');
                password = new char[0];
            }
            username = null;
        }
    }
}
