package com.vulnscope.model;

import java.time.LocalDateTime;

/** Metadata captured from a successfully validated HTTPS session and peer certificate. */
public class TlsMetadata {
    private String protocol;
    private String certificateSubject;
    private String issuer;
    private LocalDateTime validFrom;
    private LocalDateTime validUntil;
    private long daysRemaining;
    private boolean hostnameMatch = true;

    public String getProtocol() { return protocol; }
    public void setProtocol(String protocol) { this.protocol = protocol; }
    public String getCertificateSubject() { return certificateSubject; }
    public void setCertificateSubject(String certificateSubject) { this.certificateSubject = certificateSubject; }
    public String getIssuer() { return issuer; }
    public void setIssuer(String issuer) { this.issuer = issuer; }
    public LocalDateTime getValidFrom() { return validFrom; }
    public void setValidFrom(LocalDateTime validFrom) { this.validFrom = validFrom; }
    public LocalDateTime getValidUntil() { return validUntil; }
    public void setValidUntil(LocalDateTime validUntil) { this.validUntil = validUntil; }
    public long getDaysRemaining() { return daysRemaining; }
    public void setDaysRemaining(long daysRemaining) { this.daysRemaining = daysRemaining; }
    public boolean isHostnameMatch() { return hostnameMatch; }
    public void setHostnameMatch(boolean hostnameMatch) { this.hostnameMatch = hostnameMatch; }
}
