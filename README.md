# ICMP Covert Channel & Exfiltration Entropy Analyzer

An algorithmic network security detection engine that measures data randomness inside network payloads. It uses a Wireshark Lua Post-Dissector to compute Shannon Entropy on live ICMP (Ping) data strings, surfacing stealthy encrypted exfiltration channels or Command and Control (C2) tunnels that bypass signature-based firewalls.

---

## 🔬 Detection Theory & Shannon Mathematics

Traditional firewalls and Intrusion Detection Systems (IDS) rely heavily on static signatures to detect attacks. If an attacker encrypts sensitive data and encapsulates it within standard, benign protocols like ICMP or DNS, signature filters fail to trigger.

This lab utilizes **Information Theory** to solve this visibility gap. Standard operational ping payloads contain highly structured, repetitive byte blocks. Conversely, compressed or strongly encrypted traffic streams exhibit maximum information disorder.

This engine strips out the layer-4 boundaries, extracts the raw data array, and feeds it into a mathematical calculation block:

$$\text{Entropy } (H) = -\sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$

*   **Low Randomness Score (~0 to 4.5):** Highly predictable data patterns (Benign).
*   **High Randomness Score (~5.0 to 8.0):** Maximum data distribution density (Cryptographic Anomaly).

---

## 🛠️ Components & Implementation

1. **`icmp_entropy.lua`**: The math processing engine. Loops through the raw payload string array, maps byte-frequency counts, translates metrics onto a base-2 logarithm scale, and generates targeted visual security events.
2. **`send_covert_icmp.py`**: The validation framework. Generates a multi-staged traffic pattern injecting structured baseline strings directly followed by a randomized cryptographically uniform block utilizing OS random pool generators (`os.urandom`).

---

## 🚀 Lab Deployment

### 1. Register the Mathematical Engine (Windows Host)
1. Copy `icmp_entropy.lua` into your Windows Wireshark Personal Plugins folder (`%appdata%\Wireshark\plugins\`).
2. Ensure previous project hooks are cleared out of the folder to keep calculations accurate.
3. In Wireshark, press `Ctrl + Shift + L` to re-compile and execute the new Lua framework.

### 2. Inject the Traffic Profiles (WSL Terminal)
Execute the execution routine from your active Python virtual environment:
```bash
sudo ./venv/bin/python 04-entropy-detector/send_covert_icmp.py
```

---

## 📊 Forensic Investigation & Analysis

*   **Packet #1 (Benign Profile):** The packet processes quietly with a low entropy score. The protocol list view remains untouched.
*   **Packet #2 (Malicious Profiler):** The entropy calculation engine breaches the custom threshold limit (> 5.0). The **Protocol** column updates instantly to `⚠️ EXFIL` and alerts: `ALERT: High Entropy Covert Channel Detected!`.
*   **Deep Inspection:** Inspecting the **ICMP Entropy Analytics** drop-down reveals the raw float scoring block alongside an integrated high-priority **Expert Info Warning Flag**.

