package com.vulnscope.model;

import java.util.ArrayList;
import java.util.List;

/** Data model for one JSON vulnerability detection rule, including nested composite rules. */
public class DetectionRule {
    private DetectionType type;
    private String technology;
    private double minimumConfidence;
    private String header;
    private String pattern;
    private String cookiePattern;
    private String missingAttribute;
    private Integer status;
    private String endpointPattern;
    private String tlsCondition;
    private boolean httpsOnly;
    private String logic = "ALL";
    private List<DetectionRule> conditions = new ArrayList<>();

    public DetectionType getType() { return type; }
    public void setType(DetectionType type) { this.type = type; }
    public String getTechnology() { return technology; }
    public void setTechnology(String technology) { this.technology = technology; }
    public double getMinimumConfidence() { return minimumConfidence; }
    public void setMinimumConfidence(double minimumConfidence) { this.minimumConfidence = minimumConfidence; }
    public String getHeader() { return header; }
    public void setHeader(String header) { this.header = header; }
    public String getPattern() { return pattern; }
    public void setPattern(String pattern) { this.pattern = pattern; }
    public String getCookiePattern() { return cookiePattern; }
    public void setCookiePattern(String cookiePattern) { this.cookiePattern = cookiePattern; }
    public String getMissingAttribute() { return missingAttribute; }
    public void setMissingAttribute(String missingAttribute) { this.missingAttribute = missingAttribute; }
    public Integer getStatus() { return status; }
    public void setStatus(Integer status) { this.status = status; }
    public String getEndpointPattern() { return endpointPattern; }
    public void setEndpointPattern(String endpointPattern) { this.endpointPattern = endpointPattern; }
    public String getTlsCondition() { return tlsCondition; }
    public void setTlsCondition(String tlsCondition) { this.tlsCondition = tlsCondition; }
    public boolean isHttpsOnly() { return httpsOnly; }
    public void setHttpsOnly(boolean httpsOnly) { this.httpsOnly = httpsOnly; }
    public String getLogic() { return logic; }
    public void setLogic(String logic) { this.logic = logic; }
    public List<DetectionRule> getConditions() { return conditions == null ? List.of() : conditions; }
    public void setConditions(List<DetectionRule> conditions) { this.conditions = conditions == null ? new ArrayList<>() : new ArrayList<>(conditions); }
}
