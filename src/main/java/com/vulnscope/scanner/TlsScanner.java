package com.vulnscope.scanner;

import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ModuleCategory;
import com.vulnscope.model.ScanContext;
import com.vulnscope.repository.VulnerabilityRepository;
import com.vulnscope.service.DetectionEngine;

/** Runs configuration definitions tagged {@code tls-check}. */
public class TlsScanner extends DatasetScannerModule {
    public TlsScanner(DetectionEngine engine, VulnerabilityRepository repository) {
        super("TLS Configuration", ModuleCategory.CONFIGURATION, "tls-check", engine, repository);
    }

    @Override
    public String skipReason(ScanContext context) {
        HttpResponseData primary = context == null ? null : context.primaryResponse();
        if (primary == null || primary.getUrl() == null || !"https".equalsIgnoreCase(primary.getUrl().getScheme())) {
            return "Target does not use HTTPS";
        }
        return null;
    }
}
