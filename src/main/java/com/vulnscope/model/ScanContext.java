package com.vulnscope.model;

import com.vulnscope.auth.AuthSession;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Mutable in-progress assessment aggregate shared by analysis stages.
 *
 * <p>The context owns collected responses, endpoint/form discovery, technology observations,
 * metadata, policy, and sanitized secret candidates for exactly one scan ID. Controllers do not
 * access it. Once orchestration finishes, {@code ScanEngine} copies durable fields into a
 * {@link ScanResult}; raw response bodies are not copied.</p>
 */
public class ScanContext {
    private String scanId;
    private ScanTarget target;
    private List<HttpResponseData> responses = new ArrayList<>();
    private List<Endpoint> endpoints = new ArrayList<>();
    private List<FormInfo> forms = new ArrayList<>();
    private List<Technology> technologies = new ArrayList<>();
    private Map<String, String> metadata = new LinkedHashMap<>();
    private ScanPolicy policy;
    private VerificationConfig verificationConfig = new VerificationConfig();
    private List<SecretCandidate> secretCandidates = new ArrayList<>();
    private final AtomicInteger outboundRequests = new AtomicInteger(0);
    private volatile int verificationReserve = 0;
    private volatile int authReserve = 0;
    private final transient ScanContext parentBudgetContext;
    private transient AuthSession authSession;
    private AccessContext accessContext = AccessContext.GUEST;

    public ScanContext() {
        this(null);
    }

    private ScanContext(ScanContext parentBudgetContext) {
        this.parentBudgetContext = parentBudgetContext;
    }

    /** Creates an isolated child context (e.g. authenticated phase) sharing this context's global request budget. */
    public ScanContext createChildContext(AccessContext childAccessContext, AuthSession session) {
        ScanContext root = this.parentBudgetContext != null ? this.parentBudgetContext : this;
        ScanContext child = new ScanContext(root);
        child.setScanId(this.scanId);
        child.setTarget(this.target);
        child.setPolicy(this.policy);
        child.setVerificationConfig(this.verificationConfig);
        child.setAccessContext(childAccessContext);
        child.setAuthSession(session);
        return child;
    }

    public AuthSession getAuthSession() { return authSession; }
    public void setAuthSession(AuthSession authSession) { this.authSession = authSession; }
    public AccessContext getAccessContext() { return accessContext == null ? AccessContext.GUEST : accessContext; }
    public void setAccessContext(AccessContext accessContext) { this.accessContext = accessContext == null ? AccessContext.GUEST : accessContext; }

    /**
     * Clears transient session state. When {@code ScanEngine} integrates authenticated scanning,
     * callers must invoke {@link #releaseVerificationBudget()}, {@link #clearTransientAuth()},
     * and {@code AuthConfig.clearSecrets()} inside a {@code finally} block so cancellation or
     * exceptions never leave stale session or credential state.
     */
    public void clearTransientAuth() {
        if (authSession != null) {
            authSession.clear();
            authSession = null;
        }
    }

    public ScanTarget getTarget() { return target; }
    public String getScanId() { return scanId; }
    public void setScanId(String scanId) { this.scanId = scanId; }
    public void setTarget(ScanTarget target) { this.target = target; }
    public List<HttpResponseData> getResponses() { return responses; }
    public void setResponses(List<HttpResponseData> responses) { this.responses = responses == null ? new ArrayList<>() : new ArrayList<>(responses); }
    public List<Endpoint> getEndpoints() { return endpoints; }
    public void setEndpoints(List<Endpoint> endpoints) { this.endpoints = endpoints == null ? new ArrayList<>() : new ArrayList<>(endpoints); }
    public List<FormInfo> getForms() { return forms; }
    public void setForms(List<FormInfo> forms) { this.forms = forms == null ? new ArrayList<>() : new ArrayList<>(forms); }
    public List<Technology> getTechnologies() { return technologies; }
    public void setTechnologies(List<Technology> technologies) { this.technologies = technologies == null ? new ArrayList<>() : new ArrayList<>(technologies); }
    public Map<String, String> getMetadata() { return metadata; }
    public void setMetadata(Map<String, String> metadata) { this.metadata = metadata == null ? new LinkedHashMap<>() : new LinkedHashMap<>(metadata); }
    public ScanPolicy getPolicy() { return policy; }
    public void setPolicy(ScanPolicy policy) { this.policy = policy; }
    public VerificationConfig getVerificationConfig() { return verificationConfig == null ? new VerificationConfig() : verificationConfig; }
    public void setVerificationConfig(VerificationConfig verificationConfig) { this.verificationConfig = verificationConfig == null ? new VerificationConfig() : verificationConfig; }
    public List<SecretCandidate> getSecretCandidates() { return secretCandidates == null ? List.of() : secretCandidates; }
    public void setSecretCandidates(List<SecretCandidate> values) { secretCandidates = values == null ? new ArrayList<>() : new ArrayList<>(values); }
    public HttpResponseData primaryResponse() { return responses.isEmpty() ? null : responses.getFirst(); }

    public int getOutboundRequestCount() {
        return parentBudgetContext != null ? parentBudgetContext.getOutboundRequestCount() : outboundRequests.get();
    }

    public void recordOutboundRequests(int count) {
        if (parentBudgetContext != null) {
            parentBudgetContext.recordOutboundRequests(count);
        } else if (count > 0) {
            outboundRequests.addAndGet(count);
        }
    }

    public void reserveVerificationBudget() {
        if (parentBudgetContext != null) {
            parentBudgetContext.reserveVerificationBudget();
            return;
        }
        int max = policy == null ? ScanPolicy.safeDefaults().getMaxRequests() : policy.getMaxRequests();
        this.verificationReserve = max >= 20 ? Math.min(max - 5, Math.max(10, (int) Math.round(max * 0.15))) : 0;
    }

    public void releaseVerificationBudget() {
        if (parentBudgetContext != null) {
            parentBudgetContext.releaseVerificationBudget();
            return;
        }
        this.verificationReserve = 0;
    }

    public void reserveAuthBudget() {
        if (parentBudgetContext != null) {
            parentBudgetContext.reserveAuthBudget();
            return;
        }
        int max = policy == null ? ScanPolicy.safeDefaults().getMaxRequests() : policy.getMaxRequests();
        this.authReserve = max >= 40 ? Math.min(30, Math.max(15, max / 4)) : 0;
    }

    public void releaseAuthBudget() {
        if (parentBudgetContext != null) {
            parentBudgetContext.releaseAuthBudget();
            return;
        }
        this.authReserve = 0;
    }

    public int getVerificationReserve() {
        return parentBudgetContext != null ? parentBudgetContext.getVerificationReserve() : verificationReserve;
    }

    public boolean hasRemainingRequestBudget() {
        return getRemainingRequestBudget() > 0;
    }

    /** Returns the remaining request count currently available before hitting the effective cap. */
    public int getRemainingRequestBudget() {
        if (parentBudgetContext != null) {
            return parentBudgetContext.getRemainingRequestBudget();
        }
        int max = policy == null ? ScanPolicy.safeDefaults().getMaxRequests() : policy.getMaxRequests();
        int effectiveMax = Math.max(0, max - verificationReserve - authReserve);
        return Math.max(0, effectiveMax - outboundRequests.get());
    }

    /** Atomically reserves one outbound HTTP attempt if within {@code policy.getMaxRequests()} (minus active reserves). */
    public boolean tryConsumeRequestBudget() {
        if (parentBudgetContext != null) {
            return parentBudgetContext.tryConsumeRequestBudget();
        }
        int max = policy == null ? ScanPolicy.safeDefaults().getMaxRequests() : policy.getMaxRequests();
        int effectiveMax = Math.max(0, max - verificationReserve - authReserve);
        while (true) {
            int current = outboundRequests.get();
            if (current >= effectiveMax) return false;
            if (outboundRequests.compareAndSet(current, current + 1)) return true;
        }
    }
}
