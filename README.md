# 🛡️ NIDS Monitor — Network Intrusion Detection System

A real-time network intrusion detection desktop application built with **JavaFX 21** and **Pcap4J**.  
Monitors live network traffic, applies heuristic detection rules, and alerts administrators of suspicious activity through an interactive dark-themed dashboard.

---

## 📸 Features

| Feature | Description |
|---|---|
| **Live Packet Capture** | Captures real traffic via Pcap4J (requires Npcap on Windows) |
| **Simulation Mode** | Built-in traffic simulator — no Npcap needed for demos |
| **DoS / DDoS Detection** | Fires CRITICAL alert when a single source exceeds 300 pkt/s |
| **Port Scan Detection** | Detects vertical (many ports) and horizontal (many hosts) scans |
| **Brute Force Detection** | Monitors SSH (22), HTTP (80/443), FTP (21), Telnet (23) |
| **ARP Spoofing Detection** | Tracks IP→MAC bindings and alerts on conflicts |
| **Real-time Dashboard** | Live traffic chart, active connections table, alert panel |
| **Toast Notifications** | In-app popup alerts with severity color coding |
| **Report Export** | Export alerts to CSV or styled HTML report |
| **Alert Log** | Persistent `nids-alerts.log` with rolling file policy |

---

## 🏗️ Project Structure

```
src/
├── main/
│   ├── java/com/nids/
│   │   ├── app/                  # MainApp.java — JavaFX entry point
│   │   ├── controller/           # DashboardController, AlertsPanelController
│   │   ├── model/                # PacketInfo, Alert, Connection, Statistics
│   │   ├── service/              # PacketCaptureService, DetectionEngine,
│   │   │                         # AlertService, ReportService
│   │   ├── detection/            # DetectionRule (interface), DoSRule,
│   │   │                         # PortScanRule, BruteForceRule, ARPSpoofRule
│   │   └── util/                 # SimulatedTrafficGenerator, NetworkUtils,
│   │                             # ToastNotification
│   └── resources/com/nids/
│       ├── fxml/                 # Dashboard.fxml, AlertsPanel.fxml
│       ├── css/                  # dark-theme.css
│       └── logback.xml
└── test/
    └── java/com/nids/detection/  # DoSRuleTest, PortScanRuleTest,
                                  # BruteForceRuleTest
```

---

## ⚙️ Prerequisites

| Tool | Version | Notes |
|---|---|---|
| JDK | 17 or higher | JDK 25 tested and working |
| Maven | 3.9+ | Located at `C:\maven\apache-maven-3.9.6` on this machine |
| Npcap | Latest | **Windows only** — required for live capture. Install with *WinPcap API compatibility mode* checked. If absent, the app falls back to **Simulation Mode** automatically. |

---

## 🚀 Running the Application

### Option 1 — Maven JavaFX plugin (recommended for dev)
```bash
mvn javafx:run
```

### Option 2 — IntelliJ IDEA
1. Open the project (`File → Open → Java_Project`)
2. Let Maven sync dependencies
3. Run `MainApp.java` directly

### Option 3 — Fat JAR
```bash
mvn package
java -jar target/nids-app-1.0.0-SNAPSHOT.jar
```

> ⚠️ The fat JAR approach for JavaFX apps requires JavaFX modules on the module path.  
> Use the Maven plugin or IntelliJ for the simplest experience.

---

## 🧪 Running Tests

```bash
mvn test
```

**Current test coverage:**

| Test Class | Tests | What it covers |
|---|---|---|
| `DoSRuleTest` | 4 | Normal traffic OK, high-rate trigger, disable flag, reset |
| `PortScanRuleTest` | 3 | Vertical scan trigger, ACK-only ignored, reset |
| `BruteForceRuleTest` | 3 | SSH trigger, unmonitored port ignored, HTTP trigger |

All 10 tests pass with `BUILD SUCCESS`.

---

## 🔍 Detection Rules

### DoS / DDoS
- **Trigger:** > 300 packets/second from a single source IP (sliding 1s window)
- **DDoS variant:** > 1000 packets/second across all sources combined
- **Severity:** CRITICAL

### Port Scan
- **Vertical scan:** One source hits > 15 unique destination ports (SYN-only) within 5 seconds
- **Horizontal scan:** One source hits > 8 unique destination hosts on the same port
- **Severity:** HIGH

### Brute Force
- **Monitored ports:** SSH (22), HTTP (80), HTTPS (443), FTP (21), Telnet (23)
- **Trigger:** > 8 SYN connections to the same port from the same source within 30 seconds
- **Severity:** HIGH

### ARP Spoofing
- **Trigger:** Same IP claimed by a different MAC address ≥ 2 times
- **Severity:** CRITICAL

---

## 🛠️ Adding a New Detection Rule

1. Create a class in `com.nids.detection` implementing `DetectionRule`
2. Implement `analyze(PacketInfo)` — return an `Alert` on detection, `null` otherwise
3. Register it in `DetectionEngine` constructor:
   ```java
   this.rules = List.of(
       new DoSRule(),
       new PortScanRule(),
       new BruteForceRule(),
       new ARPSpoofRule(),
       new YourNewRule()   // ← add here
   );
   ```
4. Write a JUnit 5 test in `src/test/java/com/nids/detection/`

---

## 👥 Team Workflow

### Branches
- `main` — stable, working code only
- `feature/<your-name>/<feature>` — e.g. `feature/hamza/report-pdf`
- `fix/<issue>` — bug fixes

### Workflow
```bash
# Start a new feature
git checkout main
git pull origin main
git checkout -b feature/yourname/feature-name

# Work, commit often
git add src/
git commit -m "feat: add X detection rule"

# Push and open a Pull Request
git push origin feature/yourname/feature-name
```

### Commit Message Convention
| Prefix | Use for |
|---|---|
| `feat:` | New feature |
| `fix:` | Bug fix |
| `test:` | Adding or fixing tests |
| `refactor:` | Code change without behavior change |
| `docs:` | README, comments |
| `style:` | CSS / formatting only |

---

## 📦 Key Dependencies

| Library | Version | Purpose |
|---|---|---|
| JavaFX Controls + FXML | 21.0.2 | UI framework |
| Pcap4J Core | 1.8.2 | Packet capture |
| Pcap4J Packetfactory Static | 1.8.2 | Protocol parsing |
| JNA + JNA Platform | 5.13.0 | Native bridge for Pcap4J on Windows |
| Logback Classic | 1.4.14 | Logging + rolling file alerts |
| OpenCSV | 5.8 | CSV report export |
| JUnit Jupiter | 5.10.1 | Unit testing |

---

## 📄 License

MIT — see [LICENSE](LICENSE).
