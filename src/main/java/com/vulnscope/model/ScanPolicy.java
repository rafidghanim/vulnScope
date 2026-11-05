package com.vulnscope.model;

/**
 * Bounded crawl and request policy applied to one assessment.
 *
 * <p>{@link #safeDefaults()} limits page count, depth, request count, delay, redirects, and
 * origin traversal. Mutators clamp numeric limits to defensive upper bounds.</p>
 */
public class ScanPolicy {
    private int maxPages = 30;
    private int maxDepth = 2;
    private int maxRequests = 100;
    private long requestDelayMillis = 100;
    private boolean sameOriginOnly = true;
    private boolean allowSubdomains;
    private boolean followRedirects = true;
    private boolean safePostVerification = false;

    /** Returns a new independent policy initialized with the defensive defaults. */
    public static ScanPolicy safeDefaults() { return new ScanPolicy(); }
    public int getMaxPages() { return maxPages; }
    public void setMaxPages(int maxPages) { this.maxPages = clamp(maxPages, 1, 10_000); }
    public int getMaxDepth() { return maxDepth; }
    public void setMaxDepth(int maxDepth) { this.maxDepth = clamp(maxDepth, 0, 20); }
    public int getMaxRequests() { return maxRequests; }
    public void setMaxRequests(int maxRequests) { this.maxRequests = clamp(maxRequests, 1, 50_000); }
    public long getRequestDelayMillis() { return requestDelayMillis; }
    public void setRequestDelayMillis(long delay) { this.requestDelayMillis = Math.max(0, Math.min(5_000, delay)); }
    public boolean isSameOriginOnly() { return sameOriginOnly; }
    public void setSameOriginOnly(boolean sameOriginOnly) { this.sameOriginOnly = sameOriginOnly; }
    public boolean isAllowSubdomains() { return allowSubdomains; }
    public void setAllowSubdomains(boolean allowSubdomains) { this.allowSubdomains = allowSubdomains; }
    public boolean isFollowRedirects() { return followRedirects; }
    public void setFollowRedirects(boolean followRedirects) { this.followRedirects = followRedirects; }
    public boolean isSafePostVerification() { return safePostVerification; }
    public void setSafePostVerification(boolean safePostVerification) { this.safePostVerification = safePostVerification; }
    private int clamp(int value, int min, int max) { return Math.max(min, Math.min(max, value)); }
}
