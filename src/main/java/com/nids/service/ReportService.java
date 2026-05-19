package com.nids.service;

import com.nids.model.Alert;
import com.nids.model.Statistics;
import com.nids.util.NetworkUtils;
import com.opencsv.CSVWriter;
import javafx.collections.ObservableList;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

public class ReportService {

    private static final Logger log = LoggerFactory.getLogger(ReportService.class);
    private static final DateTimeFormatter DT_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final ObservableList<Alert> alertSource;
    private final Statistics statistics;

    public ReportService(ObservableList<Alert> alertSource, Statistics statistics) {
        this.alertSource = alertSource;
        this.statistics = statistics;
    }

    public void exportCsv(File outputFile) throws IOException {
        try (CSVWriter writer = new CSVWriter(new FileWriter(outputFile, StandardCharsets.UTF_8))) {
            writer.writeNext(new String[]{"ID", "Time", "Severity", "Type", "Source IP", "Message", "Acknowledged"});
            for (Alert a : alertSource) {
                writer.writeNext(a.toCsvRow());
            }
        }
        log.info("CSV report exported to {}", outputFile.getAbsolutePath());
    }

    public void exportHtml(File outputFile) throws IOException {
        String generated = LocalDateTime.now().format(DT_FMT);
        StringBuilder html = new StringBuilder();
        html.append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">")
            .append("<title>NIDS Security Report</title>")
            .append("<link rel=\"stylesheet\" href=\"https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css\">")
            .append("<style>")
            .append("body{background:#0d1117;color:#c9d1d9;font-family:'Segoe UI',sans-serif;}")
            .append(".card{background:#161b22;border:1px solid #30363d;}")
            .append(".badge-LOW{background:#238636} .badge-MEDIUM{background:#d29922}")
            .append(".badge-HIGH{background:#e05c2b} .badge-CRITICAL{background:#8b1a1a}")
            .append("table{color:#c9d1d9!important} thead{background:#1f6feb}")
            .append("</style></head><body class=\"p-4\">")
            .append("<div class=\"container-fluid\">")
            .append("<h1 class=\"mb-1\" style=\"color:#00d4ff\">&#x1F6E1; NIDS Security Report</h1>")
            .append("<p class=\"text-muted\">Generated: ").append(generated).append("</p>");

        // Statistics summary
        html.append("<div class=\"row g-3 mb-4\">")
            .append(statCard("Total Packets", String.format("%,d", statistics.getTotalPackets()), "#00d4ff"))
            .append(statCard("Total Bytes", NetworkUtils.formatBytes(statistics.getTotalBytes()), "#64ffda"))
            .append(statCard("Total Alerts", String.valueOf(statistics.getTotalAlerts()), "#ff6b6b"))
            .append(statCard("Active Connections", String.valueOf(statistics.getActiveConnections()), "#f0e68c"))
            .append("</div>");

        // Alerts table
        html.append("<h4 class=\"mb-3\" style=\"color:#64ffda\">&#x26A0; Alert Log (")
            .append(alertSource.size()).append(" alerts)</h4>")
            .append("<div class=\"table-responsive\">")
            .append("<table class=\"table table-dark table-striped table-hover table-sm\"><thead>")
            .append("<tr><th>ID</th><th>Time</th><th>Severity</th><th>Type</th><th>Source IP</th><th>Message</th><th>Ack</th></tr>")
            .append("</thead><tbody>");

        for (Alert a : alertSource) {
            html.append("<tr>")
                .append("<td>").append(a.getId()).append("</td>")
                .append("<td>").append(a.getFormattedTime()).append("</td>")
                .append("<td><span class=\"badge badge-").append(a.getSeverity().name())
                .append("\">").append(a.getSeverity().name()).append("</span></td>")
                .append("<td>").append(a.getType()).append("</td>")
                .append("<td><code>").append(a.getSourceIp()).append("</code></td>")
                .append("<td>").append(escapeHtml(a.getMessage())).append("</td>")
                .append("<td>").append(a.isAcknowledged() ? "&#x2713;" : "&#x2715;").append("</td>")
                .append("</tr>");
        }

        html.append("</tbody></table></div>")
            .append("<hr style=\"border-color:#30363d\">")
            .append("<p class=\"text-muted small\">NIDS Monitor &mdash; Network Intrusion Detection System</p>")
            .append("</div></body></html>");

        Files.writeString(outputFile.toPath(), html.toString(), StandardCharsets.UTF_8);
        log.info("HTML report exported to {}", outputFile.getAbsolutePath());
    }

    private String statCard(String label, String value, String color) {
        return "<div class=\"col-md-3\"><div class=\"card p-3 text-center\">" +
               "<h3 style=\"color:" + color + "\">" + value + "</h3>" +
               "<small class=\"text-muted\">" + label + "</small></div></div>";
    }

    private String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
