package com.vulnscope.model;

import java.util.ArrayList;
import java.util.List;

/** One data-driven technology fingerprint and its independent matching rules. */
public class FingerprintDefinition {
    private String technology;
    private TechnologyType type;
    private List<FingerprintRule> rules = new ArrayList<>();

    public String getTechnology() { return technology; }
    public void setTechnology(String technology) { this.technology = technology; }
    public TechnologyType getType() { return type; }
    public void setType(TechnologyType type) { this.type = type; }
    public List<FingerprintRule> getRules() { return rules == null ? List.of() : rules; }
    public void setRules(List<FingerprintRule> rules) { this.rules = rules == null ? new ArrayList<>() : new ArrayList<>(rules); }
}
