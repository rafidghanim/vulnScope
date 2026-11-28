package com.vulnscope;

import com.vulnscope.controller.MainController;
import com.vulnscope.service.ServiceRegistry;
import java.io.IOException;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

/**
 * JavaFX application entry point.
 *
 * <p>The launcher creates the application-wide {@link ServiceRegistry}, injects the shell
 * controller into {@code main.fxml}, applies the shared stylesheet, and displays the primary
 * stage. Feature wiring belongs in {@code ServiceRegistry}; page switching belongs in
 * {@link MainController}.</p>
 */
public class Main {
    /** Launches JavaFX via a non-Application main class so classpath java -jar works without --module-path. */
    public static void main(String[] args) {
        Application.launch(App.class, args);
    }

    public static class App extends Application {
        @Override
        public void start(Stage stage) throws IOException {
            FXMLLoader loader = new FXMLLoader(Main.class.getResource("/fxml/main.fxml"));
            ServiceRegistry services = new ServiceRegistry();
            MainController controller = new MainController(services);
            loader.setController(controller);
            Parent root = loader.load();
            Scene scene = new Scene(root, 1280, 820);
            scene.getStylesheets().add(Main.class.getResource("/css/application.css").toExternalForm());
            services.getThemeService().apply(scene);
            stage.setTitle("VulnScope — Vulnerability Assessment Assistant");
            stage.setMinWidth(1040);
            stage.setMinHeight(700);
            stage.setScene(scene);
            stage.show();
        }
    }
}
