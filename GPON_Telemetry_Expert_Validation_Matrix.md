# GPON ML-IDPS: Expert Validation Matrix for Synthetic Telemetry Bounds

**Objective:** This document defines the precise mathematical and operational boundaries for the 43 cross-layer telemetry attributes utilized in the proposed Machine Learning Intrusion Detection and Prevention System (ML-IDPS). It is intended for review by Senior GPON Architects to ensure the deterministic seed data used for TimeGAN synthesis is strictly bound by ITU-T standards, optical physics, and established telecommunications state machines.

---

## 1. Physical Layer (PHY) & DDMI Transceiver Telemetry
**Governing Standards:** ITU-T G.984.2 (PMD), SFF-8472 / SFP MSA (DDMI).

| Telemetry Attribute | Normal Range (Stable O5) | Anomaly / Attack Range | Scientific Justification & Standard |
| :--- | :--- | :--- | :--- |
| **Rx Power (dBm)** | -8.0 to -27.0 dBm | < -28.0 dBm | **ITU-T G.984.2 (Class B+)**: Receiver sensitivity threshold is -27 dBm. Drops indicate fiber tapping (macrobending) or degradation. |
| **SNR (Signal-to-Noise Ratio)** | 25.0 to 35.0 dB | 5.0 to 15.0 dB | Physics of optical transmission; sudden SNR drops correlate with active laser jamming or physical layer interference. |
| **ORL (Optical Return Loss)** | > 32.0 dB | < 15.0 dB | **ITU-T G.984.2**: Standard ODN return loss must be >32 dB. Low ORL indicates reflections from unauthorized physical taps or splices. |
| **BER (Bit Error Rate)** | $\leq 10^{-12}$ | $\geq 10^{-4}$ | **ITU-T G.984.2**: System requirement is $10^{-12}$. A spike to $10^{-4}$ triggers hardware alarms and signifies severe tampering/faults. |
| **FEC Pre-BER** | $10^{-9}$ to $10^{-7}$ | $10^{-3}$ to $10^{-2}$ | **ITU-T G.984.3 (RS(255,239))**: Captures degrading link quality before post-FEC BER is impacted. |
| **FEC Corrected Codewords** | 0 to 5 per window | 1,000+ per window | **Reed-Solomon Math**: RS(255,239) corrects up to 8 bytes per codeword. High correction rates indicate physical jamming attempts. |
| **FEC Uncorrectable Codewords**| 0 | > 50 | Indicates hardware limits exceeded; unrecoverable physical layer attack. |
| **LOS (Loss of Signal) Flag** | 0 (False) | 1 (True) | **ITU-T G.984.3**: OAM alarm triggered when Rx Power drops below detection threshold. |
| **LOF (Loss of Frame) Flag** | 0 (False) | 1 (True) | **ITU-T G.984.3**: Triggered when GTC frame synchronization fails (often follows high BER/jamming). |
| **DDMI Laser Bias Current** | 10.0 to 30.0 mA | > 40.0 mA | **SFF-8472 MSA**: Normal laser operation. Spikes indicate transceiver failing or hardware-level overdriving. |
| **DDMI Temperature** | 20.0 to 60.0 °C | > 70.0 °C | **SFF-8472 MSA**: Environmental norm. Anomalies indicate overheating (potential hardware tampering). |
| **DDMI Voltage** | 3.13 to 3.46 V | < 3.1 V or > 3.5 V | **SFF-8472 MSA**: Strict 3.3V $\pm$ 5% requirement for SFP transceivers. |

---

## 2. GTC & Control Plane Telemetry (Ranging & PLOAM)
**Governing Standards:** ITU-T G.984.3 (Transmission Convergence Layer).

| Telemetry Attribute | Normal Range (Stable O5) | Anomaly / Attack Range | Scientific Justification & Standard |
| :--- | :--- | :--- | :--- |
| **Ranging Time ($\mu$s)** | 34.0 to 36.0 $\mu$s | > 1000.0 $\mu$s | **ITU-T G.984.3**: Equalization Delay (EqD) calculations require rigid microsecond precision. SDR-cloned ONUs exhibit massive software processing delays. |
| **Attach Retries** | 0 to 1 | 5 to 100+ | Normal ONUs register immediately. Repeated O3-O4 failures indicate Rogue ONU spoofing or auth failure. |
| **Attach Frequency** | 0 to 2 per day | 100+ per minute | **State Machine Logic**: High attach/detach frequency signifies an intentional "Churn Storm" (Activation DoS). |
| **Attach Success Flag** | 1 (Success) | 0 (Failure) | Indicates whether the ONU successfully reached the stable O5 state. |
| **PLOAM Msg Count** | 1 to 5 per minute | 500+ per minute | **ITU-T G.984.3**: Normal operation uses PLOAM for periodic key exchange/polling. Floods indicate DoS. |
| **PLOAM Timing Jitter** | < 1.0 $\mu$s | > 500.0 $\mu$s | ASIC/FPGA hardware has deterministic timing. Malicious software-defined radios (SDRs) suffer from OS-level thread jitter. |
| **PLOAM Payload Entropy** | High (~0.9 - 1.0) | Low (< 0.5) | Normal PLOAM messages (e.g., encryption keys) have high entropy. Replay attacks or malformed packets exhibit low entropy. |
| **Reg Stability Index** | 0.95 to 1.0 | < 0.5 | (Time in O5) / (Total Time). Frequent drops to O1 indicate instability or active attack. |
| **Serial Number Valid** | 1 (Valid) | 0 (Duplicate/Invalid) | **ITU-T G.984.3**: OLT detects a collision if two ONUs broadcast identical SNs during the Serial_Number state. |

---

## 3. Dynamic Bandwidth Allocation (DBA) & Data Plane
**Governing Standards:** ITU-T G.984.3 (DBA Piggy-back Mode), TCP Reno/Cubic Congestion Control.

| Telemetry Attribute | Normal Range (Stable O5) | Anomaly / Attack Range | Scientific Justification & Standard |
| :--- | :--- | :--- | :--- |
| **DBRu Payloads (Bytes)** | Matches active queue | Pinned to 65535 (Max) | **ITU-T G.984.3**: Malicious ONU abuses piggy-back mode 0 to falsely claim massive buffer depths, stealing bandwidth. |
| **Queue Depth (Bytes)** | Matches DBRu | DBRu >> Queue Depth | The true physical buffer vs. the reported software buffer. Discrepancy proves malicious reporting. |
| **BW Map Grants (Bytes)** | Proportional to DBRu | Disproportionate | OLT scheduler grants slots based on DBRu; attacker monopolizes upstream map. |
| **Actual Upstream Usage** | Matches BW Grants | Near 0 (wasted slots) | Attacker steals bandwidth but sends no payload, starving the PON branch. |
| **DBA Integrity Score** | ~0.95 to 1.0 | < 0.1 | **Mathematical Metric**: (Actual Usage / Reported DBRu). Drops to 0 during a starvation attack. |
| **Victim TCP Throughput** | SLA Limits (e.g., 500 Mbps)| < 1.0 Mbps | **TCP Congestion Control**: Frame drops due to starved upstream force victim TCP stacks into congestion collapse (sawtooth decay). |
| **TCP RTX Timeouts** | 0 to 5 | 100+ | Consequence of victim buffer overflow caused by DBA starvation. |
| **Attacker RWND** | 2 to 6 MSS (Dynamic) | 15+ MSS (Pinned High) | Attacker manipulates TCP Receive Window to bypass standard flow control throttling. |
| **Up/Down Bitrate (bps)** | Variable Pareto | Sustained Max Link Cap | Detection of volumetric flooding / DDoS. |
| **Burstiness / Index** | Standard variance | > 5x Standard Dev | Detection of micro-burst anomaly injection. |
| **Multicast Joins** | 1 to 3 groups | 50+ groups | **IGMP Snooping**: Indicates unauthorized attempt to eavesdrop on broadcast/multicast downstream IPTV/admin traffic. |

---

## 4. OMCI Management Plane Telemetry
**Governing Standards:** ITU-T G.988 (OMCI).

| Telemetry Attribute | Normal Range (Stable O5) | Anomaly / Attack Range | Scientific Justification & Standard |
| :--- | :--- | :--- | :--- |
| **OMCI Create Ops** | 0 (Static in O5) | 1+ per hour | **ITU-T G.988**: ME creation occurs during provisioning. Unexpected creates equal malicious config injection. |
| **OMCI Set Ops** | 0 to 1 (Perf Polling) | 5+ per hour | Modifying MIB variables outside maintenance windows indicates Configuration Drift / Tampering. |
| **OMCI Delete Ops** | 0 | 1+ | Unauthorized removal of security Managed Entities (MEs). |
| **OMCI Response Codes** | 0 (Cmd Processed) | 1, 3, or 9 | **ITU-T G.988**: 1 (Cmd Error), 3 (Param Error), 9 (Attr Failed). Spikes indicate attacker fuzzing/guessing MIBs. |
| **OMCI Payload Entropy** | High (~0.9 - 1.0) | Low (< 0.5) | Malformed or improperly padded OMCI frames. |
| **OMCI MIC Errors** | 0 | 1+ | **ITU-T G.984.4/G.988**: AES-CMAC Message Integrity Check. Fails $\geq$ 1 definitively prove forged/injected management packets. |
| **MIB Resync Events** | 0 (Static in O5) | 1+ | OLT detects local ONU MIB corruption and forces a full rebuild. Indicates severe software tampering. |
| **VLAN Filter Config** | 0 (No changes) | > 0 | Attacker modifies VLAN tagging rules to bridge across isolated service networks. |
| **GEM Port Config** | 0 (No changes) | > 0 | Unauthorized remapping of Traffic Containers (T-CONTs) to GEM ports. |
| **MAC Bridge Config** | 0 (No changes) | > 0 | Modification of MAC learning/forwarding rules to enable traffic sniffing. |
