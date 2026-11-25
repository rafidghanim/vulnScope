package com.vulnscope.controller;

import javafx.animation.FadeTransition;
import javafx.animation.ParallelTransition;
import javafx.animation.PauseTransition;
import javafx.animation.TranslateTransition;
import javafx.application.Platform;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.util.Duration;

/**
 * Reusable non-blocking top-right toast notification component.
 * Automatically dismisses after 3.5 seconds and supports manual dismissal.
 */
public class ToastNotifier {
    private static final Duration AUTO_DISMISS_DELAY = Duration.seconds(3.5);
    private final VBox container;
    private PauseTransition activeTimer;
    private HBox activeCard;

    public ToastNotifier(VBox container) {
        this.container = container;
        if (this.container != null) {
            this.container.setPickOnBounds(false);
        }
    }

    public void showSuccess(String title, String detail) {
        show(title, detail, true);
    }

    public void showError(String title, String detail) {
        show(title, detail, false);
    }

    private void show(String title, String detail, boolean success) {
        if (container == null) return;
        if (!Platform.isFxApplicationThread()) {
            Platform.runLater(() -> show(title, detail, success));
            return;
        }
        dismissActiveImmediately();

        Label icon = new Label(success ? "✓" : "✕");
        icon.getStyleClass().add(success ? "toast-icon-success" : "toast-icon-error");

        Label titleLabel = new Label(title);
        titleLabel.getStyleClass().add("toast-title");
        VBox textCol = new VBox(2, titleLabel);
        if (detail != null && !detail.isBlank()) {
            Label detailLabel = new Label(detail);
            detailLabel.setWrapText(true);
            detailLabel.getStyleClass().add("toast-detail");
            textCol.getChildren().add(detailLabel);
        }
        HBox.setHgrow(textCol, Priority.ALWAYS);

        Button closeBtn = new Button("✕");
        closeBtn.getStyleClass().add("toast-close");
        closeBtn.setFocusTraversable(false);

        HBox card = new HBox(10, icon, textCol, closeBtn);
        card.setAlignment(Pos.CENTER_LEFT);
        card.setMaxWidth(360);
        card.setMinWidth(260);
        card.getStyleClass().addAll("toast-card", success ? "toast-success" : "toast-error");
        card.setOpacity(0);
        card.setTranslateX(18);

        activeCard = card;
        container.getChildren().setAll(card);

        closeBtn.setOnAction(e -> dismissAnimated(card));

        FadeTransition fadeIn = new FadeTransition(Duration.millis(180), card);
        fadeIn.setFromValue(0);
        fadeIn.setToValue(1);
        TranslateTransition slideIn = new TranslateTransition(Duration.millis(180), card);
        slideIn.setFromX(18);
        slideIn.setToX(0);
        new ParallelTransition(fadeIn, slideIn).play();

        PauseTransition timer = new PauseTransition(AUTO_DISMISS_DELAY);
        activeTimer = timer;
        timer.setOnFinished(e -> dismissAnimated(card));
        timer.play();
    }

    private void dismissAnimated(HBox card) {
        if (activeTimer != null) {
            activeTimer.stop();
            activeTimer = null;
        }
        FadeTransition fadeOut = new FadeTransition(Duration.millis(180), card);
        fadeOut.setFromValue(card.getOpacity());
        fadeOut.setToValue(0);
        fadeOut.setOnFinished(e -> {
            container.getChildren().remove(card);
            if (activeCard == card) activeCard = null;
        });
        fadeOut.play();
    }

    private void dismissActiveImmediately() {
        if (activeTimer != null) {
            activeTimer.stop();
            activeTimer = null;
        }
        if (activeCard != null) {
            container.getChildren().remove(activeCard);
            activeCard = null;
        }
    }
}
