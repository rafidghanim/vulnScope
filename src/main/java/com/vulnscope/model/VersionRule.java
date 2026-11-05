package com.vulnscope.model;

/** One numeric dotted-version operator/value pair from a vulnerability definition. */
public class VersionRule {
    private String operator;
    private String version;

    public String getOperator() { return operator; }
    public void setOperator(String operator) { this.operator = operator; }
    public String getVersion() { return version; }
    public void setVersion(String version) { this.version = version; }

    public String asConstraint() { return (operator == null ? "=" : operator) + version; }
}
