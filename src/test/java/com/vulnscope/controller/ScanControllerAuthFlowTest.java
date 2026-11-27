package com.vulnscope.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vulnscope.auth.AuthConfig;
import com.vulnscope.model.AccessContext;
import com.vulnscope.model.Finding;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanSettingsState;
import com.vulnscope.service.ServiceRegistry;
import org.junit.jupiter.api.Test;

class ScanControllerAuthFlowTest {

    @Test
    void controllerOperationGuardPreventsOverlappingAndRapidRepeatedStarts() {
        ServiceRegistry registry = new ServiceRegistry();
        ScanController controller = new ScanController(
                registry.getScanEngine(),
                registry.getHistoryService(),
                registry.getReportService(),
                () -> { },
                r -> { },
                null
        );

        assertFalse(controller.isOperationActive());
        assertTrue(controller.tryAcquireOperation(), "First operation acquisition must succeed");
        assertTrue(controller.isOperationActive());
        assertFalse(controller.tryAcquireOperation(), "Overlapping or rapid repeated operation must be rejected");

        controller.releaseOperation();
        assertFalse(controller.isOperationActive());
        assertTrue(controller.tryAcquireOperation(), "Operation acquisition must recover after release");
        controller.releaseOperation();
    }

    @Test
    void scanAuthConfigRespectsCheckboxWhileAuthTestConfigDoesNotRequireIt() {
        ServiceRegistry registry = new ServiceRegistry();
        ScanController controller = new ScanController(
                registry.getScanEngine(),
                registry.getHistoryService(),
                registry.getReportService(),
                () -> { },
                r -> { },
                null
        );

        // When authEnabledCheckBox is not selected (or null in headless unit context),
        // scan auth config stays disabled (null), whereas test auth config still builds an enabled config.
        assertNull(controller.buildScanAuthConfig());
        AuthConfig testCfg = controller.buildAuthTestConfig();
        assertNotNull(testCfg);
        assertTrue(testCfg.isEnabled());
        testCfg.clearSecrets();
        assertEquals(0, testCfg.getPassword().length);
        assertNull(testCfg.getUsername());
    }

    @Test
    void findingAccessContextDefaultsSafelyForHistoricalFindings() {
        Finding legacy = new Finding();
        legacy.setAccessContext(null);
        assertEquals(AccessContext.GUEST, legacy.getAccessContext());

        ScanResult historical = new ScanResult();
        assertNull(historical.getAuthSummary());
    }

    @Test
    void sharedScanSettingsStatePropagatesPolicyAndAuthToScanController() {
        ServiceRegistry registry = new ServiceRegistry();
        ScanSettingsState settings = registry.getScanSettingsState();
        settings.setMaxPages(45);
        settings.setMaxRequests(150);
        settings.setSameOriginOnly(false);
        settings.setUsername("alice");
        settings.setPassword("MemSecret!".toCharArray());
        settings.setLoginUrl("http://127.0.0.1:5000/login");

        ScanController controller = new ScanController(
                registry.getScanEngine(),
                registry.getHistoryService(),
                registry.getReportService(),
                () -> { },
                r -> { },
                null,
                null,
                settings
        );

        ScanPolicy policy = settings.toScanPolicy(true);
        assertEquals(45, policy.getMaxPages());
        assertEquals(150, policy.getMaxRequests());
        assertFalse(policy.isSameOriginOnly());
        assertTrue(policy.isSafePostVerification());

        AuthConfig cfg = controller.buildScanAuthConfig();
        assertNotNull(cfg);
        assertTrue(cfg.isAutoDiscoveryEnabled());
        assertTrue(cfg.isEnabled());
        assertEquals("http://127.0.0.1:5000/login", cfg.getLoginUrl());
        assertEquals("alice", cfg.getUsername());
        cfg.clearSecrets();
        settings.clearSecrets();
        assertEquals(0, settings.getPassword().length);
        assertEquals("", settings.getUsername());
    }
}
