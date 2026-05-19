package com.nids.util;

import com.nids.model.Alert;
import javafx.animation.FadeTransition;
import javafx.animation.PauseTransition;
import javafx.animation.SequentialTransition;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.layout.VBox;
import javafx.stage.Popup;
import javafx.stage.Stage;
import javafx.util.Duration;

public class ToastNotification {

    private ToastNotification() {}

    public static void show(Alert alert, Stage owner) {
        if (owner == null || !owner.isShowing()) return;

        Popup popup = new Popup();
        popup.setAutoFix(true);

        VBox box = new VBox(4);
        box.getStyleClass().add("toast-popup");
        box.setAlignment(Pos.CENTER_LEFT);
        box.setMaxWidth(320);

        Label severity = new Label("  " + alert.getSeverity().name() + "  ");
        severity.getStyleClass().addAll("severity-" + alert.getSeverity().name().toLowerCase());
        severity.setStyle("-fx-font-size: 11; -fx-font-weight: bold;");

        Label title = new Label(alert.getType() + " Detected");
        title.setStyle("-fx-text-fill: #ffffff; -fx-font-weight: bold; -fx-font-size: 13;");

        Label msg = new Label(truncate(alert.getMessage(), 80));
        msg.setStyle("-fx-text-fill: #c9d1d9; -fx-font-size: 11;");
        msg.setWrapText(true);

        Label src = new Label("Source: " + alert.getSourceIp() + "  |  " + alert.getFormattedTime());
        src.setStyle("-fx-text-fill: #8892b0; -fx-font-size: 10;");

        box.getChildren().addAll(severity, title, msg, src);
        box.setStyle("-fx-background-color: #1f2937; -fx-background-radius: 8; " +
                     "-fx-border-color: #374151; -fx-border-radius: 8; -fx-padding: 12 16;");

        popup.getContent().add(box);
        popup.setOpacity(0.95);

        double x = owner.getX() + owner.getWidth() - 350;
        double y = owner.getY() + 80;
        popup.show(owner, x, y);

        PauseTransition pause = new PauseTransition(Duration.millis(3500));
        FadeTransition fade = new FadeTransition(Duration.millis(500), box);
        fade.setFromValue(0.95);
        fade.setToValue(0.0);

        SequentialTransition seq = new SequentialTransition(pause, fade);
        seq.setOnFinished(e -> popup.hide());
        seq.play();
    }

    private static String truncate(String s, int maxLen) {
        if (s == null) return "";
        return s.length() <= maxLen ? s : s.substring(0, maxLen - 3) + "...";
    }
}
