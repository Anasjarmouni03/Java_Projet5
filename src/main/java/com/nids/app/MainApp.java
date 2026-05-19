package com.nids.app;

import com.nids.controller.DashboardController;
import com.nids.model.Statistics;
import com.nids.service.*;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Scene;
import javafx.stage.Stage;

import java.net.URL;

public class MainApp extends Application {

    private DashboardController dashboardController;

    @Override
    public void start(Stage primaryStage) throws Exception {
        URL fxmlUrl = getClass().getResource("/com/nids/fxml/Dashboard.fxml");
        if (fxmlUrl == null) {
            throw new IllegalStateException("Cannot find Dashboard.fxml — check resources packaging");
        }

        FXMLLoader loader = new FXMLLoader(fxmlUrl);
        Scene scene = new Scene(loader.load(), 1400, 900);

        URL cssUrl = getClass().getResource("/com/nids/css/dark-theme.css");
        if (cssUrl != null) scene.getStylesheets().add(cssUrl.toExternalForm());

        dashboardController = loader.getController();

        Statistics stats = new Statistics();
        AlertService alertService = new AlertService();
        PacketCaptureService captureService = new PacketCaptureService();
        DetectionEngine detectionEngine = new DetectionEngine(stats);
        ReportService reportService = new ReportService(alertService.getAlerts(), stats);

        dashboardController.initServices(captureService, detectionEngine, alertService, reportService, stats);
        dashboardController.setPrimaryStage(primaryStage);
        dashboardController.postInit();

        primaryStage.setTitle("NIDS Monitor — Network Intrusion Detection System");
        primaryStage.setScene(scene);
        primaryStage.setMinWidth(1100);
        primaryStage.setMinHeight(700);
        primaryStage.show();
    }

    @Override
    public void stop() {
        if (dashboardController != null) {
            dashboardController.shutdown();
        }
    }

    public static void main(String[] args) {
        launch(args);
    }
}
