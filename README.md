# Network Anomaly Detection System (NS-3 Simulation)

This repository contains the NS-3 simulation environment and scripts for a Final Year Project (FYP) focused on detecting network anomalies using Machine Learning.

## Project Overview
The core of the simulation is `scratch/fyp.cc`, which implements a star topology to simulate various network traffic patterns, including:
- **Normal Traffic**: Web browsing, video streaming, email, FTP, and VoIP.
- **DDoS Attacks**: SYN floods and connection exhaustion.
- **Brute Force Attacks**: SSH/Service brute force attempts.

The simulation generates two-level datasets:
1. `packet_features.csv`: Raw packet-level data for deep learning analysis.
2. `flow_features.csv`: Bidirectional flow-level features for traditional machine learning models (e.g., Random Forest, XGBoost).

## Environment
- **NS-3 Version**: 3.43
- **Language**: C++
- **Dependencies**: ns-3 core, internet, applications, flow-monitor, and netanim modules.

## How to Run
To run the simulation and generate the datasets:

1. Ensure you have ns-3 configured and built.
2. Place `fyp.cc` in the `scratch/` directory.
3. Run the following command from the root of the ns-3 directory:
   ```bash
   ./ns3 run scratch/fyp.cc
   ```

## Output
- `flow-monitor-results.xml`: Detailed flow statistics.
- `network-animation.xml`: For visualization using NetAnim.
- `packet_features.csv` & `flow_features.csv`: The extracted feature sets.
