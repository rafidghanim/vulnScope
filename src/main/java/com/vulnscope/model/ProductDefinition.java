package com.vulnscope.model;

/** Optional vendor and product metadata attached to a vulnerability definition. */
public class ProductDefinition {
    private String vendor;
    private String name;

    public String getVendor() { return vendor; }
    public void setVendor(String vendor) { this.vendor = vendor; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
}
