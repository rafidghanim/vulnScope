package com.vulnscope.controller;

import java.util.concurrent.Callable;
import java.util.function.Consumer;
import javafx.concurrent.Task;

/**
 * Runs blocking persistence, export, and OS-launch operations on named daemon threads so the
 * JavaFX Application Thread remains responsive.
 */
public final class UiTaskRunner {
    private UiTaskRunner() { }

    /** Executes {@code work} on a daemon thread and delivers outcomes on the JavaFX Application Thread. */
    public static <T> Task<T> run(String threadName, Callable<T> work,
                                  Consumer<T> onSuccess, Consumer<Throwable> onError) {
        Task<T> task = new Task<>() {
            @Override
            protected T call() throws Exception {
                return work.call();
            }
        };
        if (onSuccess != null) {
            task.setOnSucceeded(event -> onSuccess.accept(task.getValue()));
        }
        if (onError != null) {
            task.setOnFailed(event -> onError.accept(task.getException()));
        }
        Thread thread = new Thread(task, threadName);
        thread.setDaemon(true);
        thread.start();
        return task;
    }

    /** Executes fire-and-forget background work on a named daemon thread. */
    public static Thread runDaemon(String threadName, Runnable work) {
        Thread thread = new Thread(work, threadName);
        thread.setDaemon(true);
        thread.start();
        return thread;
    }
}
