package com.vulnscope.model;

import java.time.LocalDateTime;

/** Immutable-by-convention snapshot counters published after a repository reload. */
public class DatasetStatistics {
    private int loadedDefinitions;
    private int failedDefinitions;
    private int cveDefinitions;
    private int genericDefinitions;
    private LocalDateTime lastLoaded;

    public int getLoadedDefinitions() { return loadedDefinitions; }
    public void setLoadedDefinitions(int value) { loadedDefinitions = value; }
    public int getFailedDefinitions() { return failedDefinitions; }
    public void setFailedDefinitions(int value) { failedDefinitions = value; }
    public int getCveDefinitions() { return cveDefinitions; }
    public void setCveDefinitions(int value) { cveDefinitions = value; }
    public int getGenericDefinitions() { return genericDefinitions; }
    public void setGenericDefinitions(int value) { genericDefinitions = value; }
    public LocalDateTime getLastLoaded() { return lastLoaded; }
    public void setLastLoaded(LocalDateTime value) { lastLoaded = value; }
}
