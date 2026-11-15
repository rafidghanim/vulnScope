package com.vulnscope.scanner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vulnscope.model.Finding;
import com.vulnscope.model.ModuleCategory;
import com.vulnscope.model.ModuleExecutionOutcome;
import com.vulnscope.model.ScanContext;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;

class ScannerModuleRegistryTest {
    @Test
    void isolatesModuleFailuresAndRecordsSuccessFailedAndSkippedOutcomes() {
        ScannerModule ok = module("Working Module", ModuleCategory.PASSIVE, null, ctx -> {
            Finding finding = new Finding();
            finding.setTitle("Test Finding");
            return List.of(finding);
        });
        ScannerModule broken = module("Broken Module", ModuleCategory.PASSIVE, null, ctx -> {
            throw new IllegalStateException("regex exploded");
        });
        ScannerModule skipped = module("Skipped Module", ModuleCategory.PASSIVE, "Not applicable", ctx -> {
            throw new AssertionError("Skipped module must not execute");
        });

        ScannerModuleRegistry registry = new ScannerModuleRegistry(List.of(broken, skipped, ok));
        ScannerModuleRegistry.ExecutionBatch batch = registry.executeCategories(new ScanContext(), Set.of(ModuleCategory.PASSIVE), () -> false);

        assertEquals(1, batch.findings().size());
        assertEquals(3, batch.records().size());
        assertEquals(ModuleExecutionOutcome.FAILED, batch.records().get(0).getOutcome());
        assertEquals("regex exploded", batch.records().get(0).getMessage());
        assertEquals(ModuleExecutionOutcome.SKIPPED, batch.records().get(1).getOutcome());
        assertEquals("Not applicable", batch.records().get(1).getMessage());
        assertEquals(ModuleExecutionOutcome.SUCCESS, batch.records().get(2).getOutcome());
        assertEquals(1, batch.records().get(2).getFindingCount());
    }

    @Test
    void propagatesCancellationAndPreservesThreadInterruption() {
        AtomicBoolean cancelled = new AtomicBoolean(false);
        ScannerModule cancelsDuringRun = module("Cancelling Module", ModuleCategory.PASSIVE, null, ctx -> {
            cancelled.set(true);
            return List.of();
        });
        ScannerModule neverReached = module("After Cancel", ModuleCategory.PASSIVE, null, ctx -> {
            throw new AssertionError("Should not run after cancellation");
        });

        ScannerModuleRegistry registry = new ScannerModuleRegistry(List.of(cancelsDuringRun, neverReached));
        assertThrows(CancellationException.class,
                () -> registry.executeCategories(new ScanContext(), Set.of(ModuleCategory.PASSIVE), cancelled::get));

        Thread.currentThread().interrupt();
        try {
            assertThrows(CancellationException.class,
                    () -> registry.executeCategories(new ScanContext(), Set.of(ModuleCategory.PASSIVE), () -> false));
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

    private ScannerModule module(String name, ModuleCategory category, String skipReason,
                                 java.util.function.Function<ScanContext, List<Finding>> action) {
        return new ScannerModule() {
            @Override public String getName() { return name; }
            @Override public ModuleCategory getCategory() { return category; }
            @Override public String skipReason(ScanContext context) { return skipReason; }
            @Override public List<Finding> scan(ScanContext context) { return action.apply(context); }
        };
    }
}
