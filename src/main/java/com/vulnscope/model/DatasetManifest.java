package com.vulnscope.model;

/** Metadata read from the bundled vulnerability dataset {@code manifest.json}. */
public class DatasetManifest {
    private String name;
    private String version;
    private String updated;
    private int schemaVersion;

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getVersion() { return version; }
    public void setVersion(String version) { this.version = version; }
    public String getUpdated() { return updated; }
    public void setUpdated(String updated) { this.updated = updated; }
    public int getSchemaVersion() { return schemaVersion; }
    public void setSchemaVersion(int schemaVersion) { this.schemaVersion = schemaVersion; }
}
