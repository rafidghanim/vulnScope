package com.vulnscope.resources;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vulnscope.Main;
import com.vulnscope.controller.MainController;
import com.vulnscope.service.ServiceRegistry;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/** Opt-in graphical smoke test: run with -DrunFxSmoke=true when a display is available. */
class NavigationFxmlSmokeTest {
    @Test
    void everySidebarRouteLoadsWithoutFxmlErrors() throws Exception {
        Assumptions.assumeTrue(Boolean.getBoolean("runFxSmoke"), "Requires a graphical JavaFX environment");
        CountDownLatch finished = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();

        Platform.startup(() -> {
            try {
                MainController controller = new MainController(new ServiceRegistry());
                FXMLLoader loader = new FXMLLoader(Main.class.getResource("/fxml/main.fxml"));
                loader.setController(controller);
                loader.load();

                Field contentField = MainController.class.getDeclaredField("contentPane");
                contentField.setAccessible(true);
                StackPane content = (StackPane) contentField.get(controller);
                for (String route : List.of("showDashboard", "showNewScan", "showEndpoints", "showTechnology", "showRecon",
                        "showFindings", "showCveMatches", "showHistory", "showReports", "showSettings")) {
                    invokeRoute(controller, route);
                    assertFalse(content.getChildren().isEmpty(), route + " produced no page content");
                    Node page = content.getChildren().getFirst();
                    assertFalse(page instanceof Label label && "Unable to load this page.".equals(label.getText()),
                            route + " encountered an FXMLLoader error");
                }
            } catch (Throwable error) {
                failure.set(error);
            } finally {
                finished.countDown();
            }
        });

        assertTrue(finished.await(20, TimeUnit.SECONDS), "JavaFX navigation smoke test timed out");
        assertNull(failure.get(), () -> "JavaFX navigation failed: " + failure.get());
        CountDownLatch exited = new CountDownLatch(1);
        Platform.runLater(() -> {
            Platform.exit();
            exited.countDown();
        });
        assertTrue(exited.await(5, TimeUnit.SECONDS), "JavaFX toolkit did not shut down cleanly");
    }

    private void invokeRoute(MainController controller, String route) throws Exception {
        Method method = MainController.class.getDeclaredMethod(route);
        method.setAccessible(true);
        try {
            method.invoke(controller);
        } catch (InvocationTargetException ex) {
            if (ex.getCause() instanceof Exception exception) throw exception;
            throw ex;
        }
    }
}
