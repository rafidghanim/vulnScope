package com.vulnscope.model;

import java.util.regex.Pattern;

/** JSON-configured secret pattern with a repository-compiled transient regex. */
public class SecretPatternDefinition {
    private int schemaVersion = 1;
    private String id;
    private String name;
    private String category;
    private Severity severity;
    private String regex;
    private int identifierGroup;
    private int secretGroup;
    private boolean enabled = true;
    private transient Pattern compiledPattern;
    public int getSchemaVersion() { return schemaVersion; }
    public void setSchemaVersion(int value) { schemaVersion = value; }
    public String getId() { return id; }
    public void setId(String value) { id = value; }
    public String getName() { return name; }
    public void setName(String value) { name = value; }
    public String getCategory() { return category; }
    public void setCategory(String value) { category = value; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity value) { severity = value; }
    public String getRegex() { return regex; }
    public void setRegex(String value) { regex = value; }
    public int getIdentifierGroup() { return identifierGroup; }
    public void setIdentifierGroup(int value) { identifierGroup = value; }
    public int getSecretGroup() { return secretGroup; }
    public void setSecretGroup(int value) { secretGroup = value; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean value) { enabled = value; }
    public Pattern getCompiledPattern() { return compiledPattern; }
    public void setCompiledPattern(Pattern value) { compiledPattern = value; }
}
