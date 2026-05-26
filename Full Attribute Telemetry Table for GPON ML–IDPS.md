# **Full Attribute Telemetry Table for GPON ML–IDPS**

| Area / Threat | Telemetry Attribute | Detailed Definition | Assessment | Why it Matters (ML/IDPS Use Case) |
| ----- | ----- | ----- | ----- | ----- |
| **Rogue ONU Registration** | **Attach Retries** | Number of times an ONU retries attach before success/failure. | Good baseline, but clones may mimic normal retries. | Abnormal retry patterns indicate rogue ONU attempts. |
|  | **Ranging Time** | Time taken by ONU during ranging phase (synchronization with OLT). | Baseline included; values differ across ONU types. | Detects spoofed/modified ONUs with abnormal ranging latency. |
|  | **Serial Number** | Unique identifier broadcast during registration. | Necessary but spoofable. | Detects duplicate or invalid serial numbers. |
|  | **Attach Success/Failure Flag** | Final status of ONU registration attempt. | Already included. | Identifies churn or repeated attach failures. |
|  | **Full PLOAM Messages** | Capture complete Physical Layer OAM sequence (IDs, 10-byte payloads, precise timing). | Newly required. | Fingerprinting of legitimate vs SDR-cloned ONUs. |
|  | **PLOAM Timing Jitter** | Variance in inter-message response times during activation. | Derived. | Catches timing inconsistencies of rogue ONUs. |
|  | **Registration Stability Index** | Frequency of O5→O1 resets × PHY variability. | Derived. | Flags denial-of-service churn vs physical instability. |
| **DBA Exploitation (Uplink)** | **Granted Bandwidth (bytes)** | Amount of upstream bandwidth allocated to ONU in DBA cycle. | Baseline included. | Detects over-allocation or starvation attacks. |
|  | **Queue Depth** | Current buffer size of ONU reported to OLT. | Baseline included. | Detects overload, unfair resource use. |
|  | **DBRu Payloads** | Dynamic Bandwidth Reports sent by ONU (buffer occupancy claims). | New addition. | Detects lying ONUs that misreport buffer to gain bandwidth. |
|  | **BW Map Grants** | Downstream OLT bandwidth map assigning slots per ALLOC\_ID. | New addition. | Validates OLT’s actual resource allocation. |
|  | **Actual Upstream Usage** | Packets/bytes transmitted by ONU in allocated slots. | New addition. | Correlates DBRu ↔ BW Map ↔ real usage; integrity check. |
|  | **DBA Integrity Score** | Ratio of reported vs actual usage, rolling window. | Derived. | Detects stealth DBA exploitation. |
| **Traffic Misuse / QoS** | **Upstream Bitrate (bps)** | Average upstream throughput per ONU. | Baseline. | Identifies uplink overuse/flooding. |
|  | **Downstream Bitrate (bps)** | Average downstream throughput per ONU. | Baseline. | Detects excessive downstream abuse. |
|  | **Burstiness** | Variance/peakiness in ONU traffic over time. | Baseline. | Detects jitter-inducing burst attacks. |
|  | **Burstiness Index** | Std. dev / mean of inter-arrival times. | Derived. | More sensitive detection of micro-burst anomalies. |
|  | **Multicast Group Membership** | List of multicast groups joined by ONU. | Baseline. | Detects multicast flooding or unauthorized joins. |
| **OMCI Tampering / Drift** | **OMCI Create Ops** | Number/type of create operations sent via OMCI. | Baseline. | Logs config changes at ONU. |
|  | **OMCI Delete Ops** | Delete operations recorded. | Baseline. | Detects malicious config removal. |
|  | **OMCI Set Ops** | Update operations with parameters. | Baseline. | Detects config drift. |
|  | **OMCI Response Codes** | Return codes for OMCI requests. | Baseline. | Identifies abnormal responses, errors. |
|  | **Full OMCI Payloads** | Full 48-byte payload of each OMCI message. | New addition. | Content-aware anomaly detection. |
|  | **Periodic MIB Snapshots** | Periodic state dump of ONU MIB, esp. security-critical MEs. | New addition. | Drift detection vs golden configuration. |
|  | **OMCI→DBA Correlation Flag** | Correlation if config change is followed by DBA anomaly. | Derived. | Identifies chained attacks (config \+ resource abuse). |
| **Downstream Misuse / Eavesdropping** | **VLAN Filter Config (OMCI)** | VLAN filtering rules in ONU. | New addition. | Detects misconfig enabling sniffing. |
|  | **GEM Port Config** | Mapping of GEM ports to traffic containers. | New addition. | Prevents VLAN leakage, promiscuous ONU. |
|  | **MAC Bridge Config** | MAC bridge MEs and port filters. | New addition. | Detects redirection/sniffing attempts. |
| **Churn Storms / DoS** | **Attach Frequency** | Number of attach/detach attempts per window. | Baseline. | Detects churn-induced DoS. |
|  | **Rx Power** | Received optical signal power (dBm). | Baseline PHY stat. | Detects fiber degradation. |
|  | **BER (Bit Error Rate)** | Ratio of erroneous bits to total received. | Baseline PHY stat. | Identifies degraded signal quality. |
|  | **SNR (Signal-to-Noise Ratio)** | Ratio of signal to background noise. | Baseline PHY stat. | Low SNR suggests interference/eavesdropping. |
|  | **LOS (Loss of Signal)** | Event: signal loss at ONU receiver. | Baseline PHY stat. | Detects fiber cut/power failure. |
|  | **LOF (Loss of Frame)** | Event: ONU loses synchronization with GTC frame. | Baseline PHY stat. | Detects synchronization attacks/fiber faults. |
|  | **ORL (Optical Return Loss)** | Reflection measurement in optical link. | Baseline PHY stat. | Detects risk of eavesdropping from reflections. |
|  | **FEC Pre-BER** | Bit error rate before forward error correction. | New addition. | Sensitive signal of degrading link before user notices. |
|  | **FEC Corrected Codewords** | Number of corrected codewords per interval. | New addition. | Detects recoverable degradation. |
|  | **FEC Uncorrectable Codewords** | Number of uncorrectable codewords. | New addition. | Detects severe link failures or injected noise. |
|  | **DDMI Laser Bias Current** | Bias current of ONU laser transmitter. | New addition. | Detects hardware tampering or failure. |
|  | **DDMI Temperature** | Module temperature. | New addition. | Predicts impending transceiver failures. |
|  | **DDMI Voltage** | Supply voltage of ONU module. | New addition. | Detects unstable hardware environments. |
|  | **Churn vs PHY Correlation** | Match churn frequency with PHY anomalies. | Derived. | Distinguishes DoS from natural fiber issues. |
| **Cross-Layer Features** | **Time-Synced Index (olt\_id, pon\_port, onu\_id, ts)** | Unified index across all logs. | Required. | Enables correlation across layers. |
|  | **Cross-Layer Feature Vectors** | Joined attributes across attach, DBA, OMCI, PHY in common windows. | New step. | Let ML learn full attack chains. |

