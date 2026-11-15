package com.vulnscope.scanner;

import com.vulnscope.model.Finding;
import com.vulnscope.model.ModuleCategory;
import com.vulnscope.model.ModuleExecutionOutcome;
import com.vulnscope.model.ModuleExecutionRecord;
import com.vulnscope.model.ScanContext;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Ordered registry that executes scanner-module strategies by phase category.
 *
 * <p>Registration is constructor-based in {@code ServiceRegistry}. The registry isolates
 * non-cancellation module failures, records module execution outcomes, and leaves deduplication
 * and prioritization to {@code FindingEngine}.</p>
 */
public class ScannerModuleRegistry {
    private static final Logger LOGGER = Logger.getLogger(ScannerModuleRegistry.class.getName());
    private final List<ScannerModule> modules;

    /** Combined findings and per-module execution records for one category batch. */
    public record ExecutionBatch(List<Finding> findings, List<ModuleExecutionRecord> records) { }

    /** Freezes module order for the lifetime of the application composition root. */
    public ScannerModuleRegistry(List<ScannerModule> modules) {
        this.modules = List.copyOf(modules);
    }

    /** Executes every registered module in registration order. */
    public List<Finding> runAll(ScanContext context) {
        return runCategories(context, Set.copyOf(java.util.Arrays.asList(ModuleCategory.values())));
    }

    /** Executes only modules whose category is present in {@code categories}. */
    public List<Finding> runCategories(ScanContext context, Set<ModuleCategory> categories) {
        return executeCategories(context, categories, () -> false).findings();
    }

    /** Executes modules in {@code categories} with per-module exception isolation and cancellation checks. */
    public ExecutionBatch executeCategories(ScanContext context, Set<ModuleCategory> categories, BooleanSupplier cancelled) {
        return executeMatching(context, module -> categories.contains(module.getCategory()), cancelled);
    }

    /** Executes only modules whose names are in {@code moduleNames}, avoiding redundant origin-level checks. */
    public ExecutionBatch executeSelected(ScanContext context, Set<String> moduleNames, BooleanSupplier cancelled) {
        return executeMatching(context, module -> moduleNames.contains(module.getName()), cancelled);
    }

    private ExecutionBatch executeMatching(ScanContext context, java.util.function.Predicate<ScannerModule> filter,
                                           BooleanSupplier cancelled) {
        BooleanSupplier cancelCheck = cancelled == null ? () -> false : cancelled;
        List<Finding> findings = new ArrayList<>();
        List<ModuleExecutionRecord> records = new ArrayList<>();
        for (ScannerModule module : modules) {
            if (!filter.test(module)) continue;
            checkCancelled(cancelCheck);
            String skipReason = module.skipReason(context);
            if (skipReason != null && !skipReason.isBlank()) {
                LOGGER.info(() -> "Skipping scanner module " + module.getName() + ": " + skipReason);
                records.add(new ModuleExecutionRecord(module.getName(), module.getCategory(), ModuleExecutionOutcome.SKIPPED, 0, skipReason));
                continue;
            }
            LOGGER.info(() -> "Executing scanner module: " + module.getName());
            try {
                List<Finding> produced = module.scan(context);
                checkCancelled(cancelCheck);
                List<Finding> safeProduced = produced == null ? List.of() : produced;
                findings.addAll(safeProduced);
                records.add(new ModuleExecutionRecord(module.getName(), module.getCategory(), ModuleExecutionOutcome.SUCCESS, safeProduced.size(), null));
            } catch (CancellationException ex) {
                throw ex;
            } catch (RuntimeException ex) {
                checkCancelled(cancelCheck);
                String detail = sanitizeError(ex);
                LOGGER.log(Level.WARNING, "Scanner module failed: " + module.getName() + " (" + detail + ")", ex);
                records.add(new ModuleExecutionRecord(module.getName(), module.getCategory(), ModuleExecutionOutcome.FAILED, 0, detail));
            }
        }
        return new ExecutionBatch(findings, records);
    }

    public List<ScannerModule> getModules() { return modules; }

    private void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) {
            throw new CancellationException("The scan was cancelled.");
        }
    }

    private String sanitizeError(RuntimeException ex) {
        String message = ex.getMessage();
        return (message == null || message.isBlank()) ? ex.getClass().getSimpleName() : message;
    }
}
