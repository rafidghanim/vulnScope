package com.vulnscope.model;

import java.util.ArrayList;
import java.util.List;

/** Root JSON persistence envelope containing independent completed scan instances. */
public class ScanHistory {
    private List<ScanResult> scans = new ArrayList<>();

    public List<ScanResult> getScans() { return scans; }
    public void setScans(List<ScanResult> scans) { this.scans = scans == null ? new ArrayList<>() : new ArrayList<>(scans); }
}
