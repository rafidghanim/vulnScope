package com.vulnscope.controller;

import javafx.fxml.FXML;
import javafx.scene.control.Label;

/** Simple reusable controller for static informational content in {@code info.fxml}. */
public class InfoController {
    @FXML private Label headingLabel;
    @FXML private Label subtitleLabel;
    @FXML private Label contentLabel;
    private final String heading;
    private final String subtitle;
    private final String content;

    public InfoController(String heading, String subtitle, String content) {
        this.heading = heading;
        this.subtitle = subtitle;
        this.content = content;
    }

    @FXML private void initialize() {
        headingLabel.setText(heading);
        subtitleLabel.setText(subtitle);
        contentLabel.setText(content);
    }
}
