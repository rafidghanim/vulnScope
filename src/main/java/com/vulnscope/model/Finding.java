package com.vulnscope.model;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Persistable observation produced by a scanner module or vulnerability definition match.
 *
 * <p>A finding retains scan, origin, endpoint, evidence, confidence, and remediation ownership.
 * Its statuses deliberately distinguish potential, likely, informational, and manually reviewed
 * states; automated scanning never assigns manual confirmation.</p>
 */
public class Finding {
    private String id;
    private String definitionId;
    private String title;
    private VulnerabilityCategory category;
    private Severity severity;
    private double cvss;
    private double confidence;
    private String target;
    private String endpoint;
    private String httpMethod;
    private String parameter;
    private List<Evidence> evidence = new ArrayList<>();
    private String description;
    private String recommendation;
    private FindingStatus status;
    private VerificationStatus verificationStatus;
    private String verificationNotes;
    private String reflectionContext;
    private String encodingAnalysis;
    private String browserValidationStatus;
    private List<String> cwe = new ArrayList<>();
    private List<String> references = new ArrayList<>();
    private String technology;
    private String scanId;
    private java.net.URI origin;
    private AccessContext accessContext = AccessContext.GUEST;
    private String authProfileId;
    private String roleLabel;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getDefinitionId() { return definitionId; }
    public void setDefinitionId(String definitionId) { this.definitionId = definitionId; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public VulnerabilityCategory getCategory() { return category; }
    public void setCategory(VulnerabilityCategory category) { this.category = category; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }
    public double getCvss() { return cvss; }
    public void setCvss(double cvss) { this.cvss = cvss; }
    public double getConfidence() { return confidence; }
    public void setConfidence(double confidence) { this.confidence = Math.max(0, Math.min(100, confidence)); }
    public String getTarget() { return target; }
    public void setTarget(String target) { this.target = target; }
    public String getEndpoint() { return endpoint; }
    public void setEndpoint(String endpoint) { this.endpoint = endpoint; }
    public String getHttpMethod() { return httpMethod; }
    public void setHttpMethod(String httpMethod) { this.httpMethod = httpMethod; }
    public String getParameter() { return parameter; }
    public void setParameter(String parameter) { this.parameter = parameter; }
    public List<Evidence> getEvidence() { return evidence == null ? List.of() : evidence; }
    public void setEvidence(List<Evidence> evidence) { this.evidence = evidence == null ? new ArrayList<>() : new ArrayList<>(evidence); }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public String getRecommendation() { return recommendation; }
    public void setRecommendation(String recommendation) { this.recommendation = recommendation; }
    public FindingStatus getStatus() { return status; }
    public void setStatus(FindingStatus status) { this.status = status; }
    public VerificationStatus getVerificationStatus() { return verificationStatus; }
    public void setVerificationStatus(VerificationStatus verificationStatus) { this.verificationStatus = verificationStatus; }
    public String getVerificationNotes() { return verificationNotes; }
    public void setVerificationNotes(String verificationNotes) { this.verificationNotes = verificationNotes; }
    public String getReflectionContext() { return reflectionContext; }
    public void setReflectionContext(String reflectionContext) { this.reflectionContext = reflectionContext; }
    public String getEncodingAnalysis() { return encodingAnalysis; }
    public void setEncodingAnalysis(String encodingAnalysis) { this.encodingAnalysis = encodingAnalysis; }
    public String getBrowserValidationStatus() { return browserValidationStatus; }
    public void setBrowserValidationStatus(String browserValidationStatus) { this.browserValidationStatus = browserValidationStatus; }
    public List<String> getCwe() { return cwe == null ? List.of() : cwe; }
    public void setCwe(List<String> cwe) { this.cwe = cwe == null ? new ArrayList<>() : new ArrayList<>(cwe); }
    public List<String> getReferences() { return references == null ? List.of() : references; }
    public void setReferences(List<String> references) { this.references = references == null ? new ArrayList<>() : new ArrayList<>(references); }
    public String getTechnology() { return technology; }
    public void setTechnology(String technology) { this.technology = technology; }
    public String getScanId() { return scanId; }
    public void setScanId(String scanId) { this.scanId = scanId; }
    public java.net.URI getOrigin() { return origin; }
    public void setOrigin(java.net.URI origin) { this.origin = origin; }
    public AccessContext getAccessContext() { return accessContext == null ? AccessContext.GUEST : accessContext; }
    public void setAccessContext(AccessContext accessContext) { this.accessContext = accessContext == null ? AccessContext.GUEST : accessContext; }
    public String getAuthProfileId() { return authProfileId; }
    public void setAuthProfileId(String authProfileId) { this.authProfileId = authProfileId; }
    public String getRoleLabel() { return roleLabel; }
    public void setRoleLabel(String roleLabel) { this.roleLabel = roleLabel; }
    public String fingerprintKey() { return String.join("|", safe(definitionId), safe(endpoint), safe(parameter)).toLowerCase(Locale.ROOT); }
    public double getRiskScore() { return (severity == null ? 0 : severity.ordinal()) * confidence; }
    public String getConfidenceLabel() {
        if (confidence >= 90) return "VERY HIGH";
        if (confidence >= 70) return "HIGH";
        if (confidence >= 40) return "MEDIUM";
        return "LOW";
    }

    /** Formats optional verification and reflection analysis metadata for UI and report detail views. */
    public String formatVerificationDetails() {
        StringBuilder sb = new StringBuilder();
        if (verificationStatus != null) sb.append("Verification Status: ").append(verificationStatus).append('\n');
        if (httpMethod != null && !httpMethod.isBlank()) sb.append("HTTP Method: ").append(httpMethod).append('\n');
        if (parameter != null && !parameter.isBlank()) sb.append("Parameter: ").append(parameter).append('\n');
        if (reflectionContext != null && !reflectionContext.isBlank()) sb.append("Reflection Context: ").append(reflectionContext).append('\n');
        if (encodingAnalysis != null && !encodingAnalysis.isBlank()) sb.append("Encoding Analysis: ").append(encodingAnalysis).append('\n');
        if (browserValidationStatus != null && !browserValidationStatus.isBlank()) sb.append("Browser Execution Validation: ").append(browserValidationStatus).append('\n');
        if (verificationNotes != null && !verificationNotes.isBlank()) sb.append("Verification Notes: ").append(verificationNotes).append('\n');
        return sb.toString().trim();
    }
    private String safe(String value) { return value == null ? "" : value; }
}
