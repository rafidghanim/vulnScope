package com.vulnscope.model;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * Persisted completed assessment for one target and one scan instance.
 *
 * <p>The result is the ownership boundary for endpoints, technologies, findings, forms, TLS
 * metadata, and sanitized secret candidates. Two results for the same origin are never merged.
 * Legacy vulnerability fields remain readable so older history entries can still be exported.</p>
 */
public class ScanResult {
    private String id;
    private ScanTarget target;
    private LocalDateTime timestamp;
    private int httpStatus;
    private long scanDurationMillis;
    private List<Technology> technologies = new ArrayList<>();
    private List<Vulnerability> vulnerabilities = new ArrayList<>();
    private List<Finding> findings = new ArrayList<>();
    private List<Endpoint> endpoints = new ArrayList<>();
    private List<FormInfo> forms = new ArrayList<>();
    private TlsMetadata tlsMetadata;
    private ScanPolicy policy;
    private int requestCount;
    private int pagesCrawled;
    private java.net.URI origin;
    private List<SecretCandidate> secretCandidates = new ArrayList<>();
    private ScanStatus status;
    private String errorMessage;
    private List<ModuleExecutionRecord> moduleResults = new ArrayList<>();
    private AuthSummary authSummary;

    public ScanResult() { }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public ScanTarget getTarget() { return target; }
    public void setTarget(ScanTarget target) { this.target = target; }
    public LocalDateTime getTimestamp() { return timestamp; }
    public void setTimestamp(LocalDateTime timestamp) { this.timestamp = timestamp; }
    public int getHttpStatus() { return httpStatus; }
    public void setHttpStatus(int httpStatus) { this.httpStatus = httpStatus; }
    public long getScanDurationMillis() { return scanDurationMillis; }
    public void setScanDurationMillis(long scanDurationMillis) { this.scanDurationMillis = scanDurationMillis; }
    public List<Technology> getTechnologies() { return technologies; }
    public void setTechnologies(List<Technology> technologies) { this.technologies = technologies == null ? new ArrayList<>() : new ArrayList<>(technologies); }
    public List<Vulnerability> getVulnerabilities() { return vulnerabilities; }
    public void setVulnerabilities(List<Vulnerability> vulnerabilities) { this.vulnerabilities = vulnerabilities == null ? new ArrayList<>() : new ArrayList<>(vulnerabilities); }
    public List<Finding> getFindings() { return findings == null ? List.of() : findings; }
    public void setFindings(List<Finding> findings) { this.findings = findings == null ? new ArrayList<>() : new ArrayList<>(findings); }
    public List<Endpoint> getEndpoints() { return endpoints == null ? List.of() : endpoints; }
    public void setEndpoints(List<Endpoint> endpoints) { this.endpoints = endpoints == null ? new ArrayList<>() : new ArrayList<>(endpoints); }
    public List<FormInfo> getForms() { return forms == null ? List.of() : forms; }
    public void setForms(List<FormInfo> forms) { this.forms = forms == null ? new ArrayList<>() : new ArrayList<>(forms); }
    public TlsMetadata getTlsMetadata() { return tlsMetadata; }
    public void setTlsMetadata(TlsMetadata tlsMetadata) { this.tlsMetadata = tlsMetadata; }
    public ScanPolicy getPolicy() { return policy; }
    public void setPolicy(ScanPolicy policy) { this.policy = policy; }
    public int getRequestCount() { return requestCount; }
    public void setRequestCount(int requestCount) { this.requestCount = requestCount; }
    public int getPagesCrawled() { return pagesCrawled; }
    public void setPagesCrawled(int pagesCrawled) { this.pagesCrawled = pagesCrawled; }
    public java.net.URI getOrigin() { return origin; }
    public void setOrigin(java.net.URI origin) { this.origin = origin; }
    public List<SecretCandidate> getSecretCandidates() { return secretCandidates == null ? List.of() : secretCandidates; }
    public void setSecretCandidates(List<SecretCandidate> values) { secretCandidates = values == null ? new ArrayList<>() : new ArrayList<>(values); }
    public ScanStatus getStatus() { return status; }
    public void setStatus(ScanStatus status) { this.status = status; }
    public String getErrorMessage() { return errorMessage; }
    public void setErrorMessage(String errorMessage) { this.errorMessage = errorMessage; }
    public List<ModuleExecutionRecord> getModuleResults() { return moduleResults == null ? List.of() : moduleResults; }
    public void setModuleResults(List<ModuleExecutionRecord> moduleResults) {
        this.moduleResults = moduleResults == null ? new ArrayList<>() : new ArrayList<>(moduleResults);
    }
    public AuthSummary getAuthSummary() { return authSummary; }
    public void setAuthSummary(AuthSummary authSummary) { this.authSummary = authSummary; }

    public List<String> getWarnings() {
        return getModuleResults().stream()
                .filter(record -> record.getOutcome() == ModuleExecutionOutcome.FAILED)
                .map(record -> record.getModuleName() + ": " + (record.getMessage() == null || record.getMessage().isBlank() ? "Module execution failed" : record.getMessage()))
                .toList();
    }
}
