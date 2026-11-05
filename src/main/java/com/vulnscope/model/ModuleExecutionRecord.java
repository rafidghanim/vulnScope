package com.vulnscope.model;

/** Diagnostic record of one scanner module execution within a scan. */
public class ModuleExecutionRecord {
    private String moduleName;
    private ModuleCategory category;
    private ModuleExecutionOutcome outcome;
    private int findingCount;
    private String message;

    public ModuleExecutionRecord() { }

    public ModuleExecutionRecord(String moduleName, ModuleCategory category, ModuleExecutionOutcome outcome,
                                 int findingCount, String message) {
        this.moduleName = moduleName;
        this.category = category;
        this.outcome = outcome;
        this.findingCount = findingCount;
        this.message = message;
    }

    public String getModuleName() { return moduleName; }
    public void setModuleName(String moduleName) { this.moduleName = moduleName; }
    public ModuleCategory getCategory() { return category; }
    public void setCategory(ModuleCategory category) { this.category = category; }
    public ModuleExecutionOutcome getOutcome() { return outcome; }
    public void setOutcome(ModuleExecutionOutcome outcome) { this.outcome = outcome; }
    public int getFindingCount() { return findingCount; }
    public void setFindingCount(int findingCount) { this.findingCount = findingCount; }
    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
}
