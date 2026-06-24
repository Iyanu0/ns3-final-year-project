/*
 * Features:
 * 1. Topology: Star Topology should be ISP traffic + ddos + brutforce ---> router --->> user/server
 * 2. Addressing: Strict Subnetting (10.1=Normal, 10.2=DDoS, 10.3=Brute)
 * 3. Traffic Models: Normal, DDoS, Brute Force
 * 4. Two-Level Dataset: Packet-level + Flow-level features
 * 5. Enhanced Features: Ports, TCP Flags, Inter-arrival times
 * 6. Correct mathematical calculations for metrics
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/applications-module.h"
#include "ns3/flow-monitor-module.h"
#include "ns3/netanim-module.h"  //i incorporated the visualisation method so you can view and see real life how things work
#include <fstream>
#include <iostream>
#include <iomanip>
#include <map>
#include <cmath>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("SecurityMonitoringSimulation");

// =========================================================================
// FIX 1: WELFORD'S ONLINE ALGORITHM
// =========================================================================
// Problem: Original FlowStats stored every IAT value in std::vector<double>.
// Over a 2-hour simulation with high-volume DDoS, these vectors grow to
// millions of entries per flow. RAM fills up and the OS kills the process
// before ExportFlowFeatures() is ever reached. Zero data is saved.
//
// Solution: Welford's online algorithm computes mean and variance in a
// single pass with O(1) memory. No history is stored. Memory cost is
// exactly 3 doubles per direction per flow (count, mean, m2) regardless
// of how many packets the flow contains.
//
// Math:
//   On each new value x_k:
//     delta  = x_k - mean
//     mean  += delta / count
//     delta2 = x_k - mean   (recalculated AFTER mean update - intentional)
//     M2    += delta * delta2
//   Sample std dev = sqrt(M2 / (count - 1))
// =========================================================================
struct WelfordStats {
    uint32_t count = 0;
    double   mean  = 0.0;
    double   m2    = 0.0;

    void update(double newValue) {
        count++;
        double delta  = newValue - mean;
        mean         += delta / count;
        double delta2 = newValue - mean;
        m2           += delta * delta2;
    }

    double getMean() const {
        return (count > 0) ? mean : 0.0;
    }

    double getStdDev() const {
        return (count >= 2) ? std::sqrt(m2 / (count - 1)) : 0.0;
    }
};

// --- Flow Tracking Structures ---
// Changed from unidirectional to bidirectional flow identification
// This matches CICIDS2017 approach where a TCP connection (client<->server) is ONE flow, not two
// Benefits: (1) More realistic flow representation (2) Enables fwd/bwd feature calculation
// (3) Reduces flow count by ~50% (4) Better attack detection (see full conversation)
struct FlowKey {
    std::string clientIP;      // Changed: Always the initiator (smaller IP or first seen)
    std::string serverIP;      // Changed: Always the responder
    uint16_t clientPort;       // Changed: Ephemeral port (high number)
    uint16_t serverPort;       // Changed: Service port (well-known)
    uint8_t protocol;

    bool operator<(const FlowKey& other) const {
        if (clientIP != other.clientIP) return clientIP < other.clientIP;
        if (serverIP != other.serverIP) return serverIP < other.serverIP;
        if (clientPort != other.clientPort) return clientPort < other.clientPort;
        if (serverPort != other.serverPort) return serverPort < other.serverPort;
        return protocol < other.protocol;
    }
};

struct FlowStats {
    uint32_t packetCount;
    uint64_t totalBytes;
    double startTime;
    double lastPacketTime;
    // =========================================================================
    // FIX 1 APPLIED: std::vector<double> interArrivalTimes, fwdIAT, bwdIAT
    // replaced with WelfordStats structs.
    // Original vectors grew unboundedly and caused RAM exhaustion.
    // WelfordStats computes identical Mean and StdDev results in O(1) space.
    // =========================================================================
    uint8_t tcpFlagsOR;
    std::string label;

    // BIDIRECTIONAL STATISTICS
    // Track forward (client->server) and backward (server->client) separately
    // This is CRITICAL for CICIDS2017-style features
    uint32_t fwdPacketCount;
    uint32_t bwdPacketCount;
    uint64_t fwdBytes;
    uint64_t bwdBytes;

    WelfordStats iatStats;     // replaces std::vector<double> interArrivalTimes
    WelfordStats fwdIatStats;  // replaces std::vector<double> fwdIAT
    WelfordStats bwdIatStats;  // replaces std::vector<double> bwdIAT

    // Constructor to initialize bidirectional stats
    FlowStats() : packetCount(0), totalBytes(0), startTime(0), lastPacketTime(0),
                  tcpFlagsOR(0), fwdPacketCount(0), bwdPacketCount(0),
                  fwdBytes(0), bwdBytes(0) {}
};

// --- Global Variables ---
// FIX 3: packetCsv removed entirely.
// Original re-enabled packet CSV writing with std::endl on every line,
// flushing the OS buffer 25+ million times. This causes massive I/O
// throttling and generates a multi-GB file unused by the flow-based model.
std::ofstream flowCsv;
std::map<FlowKey, FlowStats> flowTable;
Ptr<FlowMonitor> monitor;

// Global counter for total exported flows to fix the console count
uint64_t totalFlowsExported = 0;

//  Track last packet time per direction for bidirectional IAT
std::map<FlowKey, double> lastFwdPacketTime;
std::map<FlowKey, double> lastBwdPacketTime;

// --- Helper: Traffic Labelling ---
// Labels traffic based on source IP subnet for deterministic classification
// This approach ensures consistent labeling across packet and flow levels
std::string GetTrafficLabel(Ipv4Address srcAddress)
{
    std::ostringstream oss;
    srcAddress.Print(oss);
    std::string ipStr = oss.str();

    if (ipStr.find("10.1.") == 0) return "NORMAL";
    if (ipStr.find("10.2.") == 0) return "DDOS";
    if (ipStr.find("10.3.") == 0) return "BRUTE_FORCE";
    if (ipStr == "192.168.1.2") return "SERVER";
    return "UNKNOWN";
}

// --- Extract TCP Flags ---
// Extracts TCP flags for behavioral analysis - critical for detecting SYN floods, scans, etc.
// Returns bit-encoded flags: FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20
uint8_t ExtractTcpFlags(Ptr<const Packet> packet)
{
    Ptr<Packet> p = packet->Copy();

    // Remove headers to get to TCP
    PppHeader pppHeader;
    if (p->RemoveHeader(pppHeader)) {
        Ipv4Header ipHeader;
        if (p->RemoveHeader(ipHeader)) {
            if (ipHeader.GetProtocol() == 6) { // TCP
                TcpHeader tcpHeader;
                if (p->PeekHeader(tcpHeader)) {
                    uint8_t flags = 0;
                    if (tcpHeader.GetFlags() & TcpHeader::FIN) flags |= 0x01;
                    if (tcpHeader.GetFlags() & TcpHeader::SYN) flags |= 0x02;
                    if (tcpHeader.GetFlags() & TcpHeader::RST) flags |= 0x04;
                    if (tcpHeader.GetFlags() & TcpHeader::PSH) flags |= 0x08;
                    if (tcpHeader.GetFlags() & TcpHeader::ACK) flags |= 0x10;
                    if (tcpHeader.GetFlags() & TcpHeader::URG) flags |= 0x20;
                    return flags;
                }
            }
        }
    }
    return 0;
}

// =========================================================================
// FIX 2 HELPER: EXPORT A SINGLE FLOW TO CSV
// =========================================================================
// Extracted into its own function so it can be called by both:
//   (a) CheckFlowTimeouts() during the simulation whenever a flow expires
//   (b) ExportFlowFeatures() at end of simulation for remaining active flows
// All IAT statistics are pulled directly from WelfordStats.getMean() and
// getStdDev() — no vector iteration, no post-hoc calculation needed.
// =========================================================================
void ExportSingleFlow(const FlowKey& fk, const FlowStats& fs)
{
    totalFlowsExported++;
    double duration = fs.lastPacketTime - fs.startTime;
    if (duration < 0.000001) duration = 0.000001;

    double avgPacketSize    = fs.packetCount > 0    ? (double)fs.totalBytes    / fs.packetCount    : 0;
    double packetsPerSecond = fs.packetCount / duration;
    double bytesPerSecond   = fs.totalBytes  / duration;

    double fwdAvgPacketSize = fs.fwdPacketCount > 0 ? (double)fs.fwdBytes / fs.fwdPacketCount : 0;
    double bwdAvgPacketSize = fs.bwdPacketCount > 0 ? (double)fs.bwdBytes / fs.bwdPacketCount : 0;
    double fwdPacketsPerSec = fs.fwdPacketCount / duration;
    double bwdPacketsPerSec = fs.bwdPacketCount / duration;
    double fwdBytesPerSec   = fs.fwdBytes       / duration;
    double bwdBytesPerSec   = fs.bwdBytes       / duration;

    flowCsv << std::fixed << std::setprecision(6)
            << fk.clientIP                  << ","
            << fk.serverIP                  << ","
            << fk.clientPort                << ","
            << fk.serverPort                << ","
            << (int)fk.protocol             << ","
            << duration                     << ","
            << fs.packetCount               << ","
            << fs.totalBytes                << ","
            << avgPacketSize                << ","
            << packetsPerSecond             << ","
            << bytesPerSecond               << ","
            << fs.iatStats.getMean()        << ","
            << fs.iatStats.getStdDev()      << ","
            << (int)fs.tcpFlagsOR           << ","
            << fs.fwdPacketCount            << ","
            << fs.bwdPacketCount            << ","
            << fs.fwdBytes                  << ","
            << fs.bwdBytes                  << ","
            << fwdAvgPacketSize             << ","
            << bwdAvgPacketSize             << ","
            << fwdPacketsPerSec             << ","
            << bwdPacketsPerSec             << ","
            << fwdBytesPerSec               << ","
            << bwdBytesPerSec               << ","
            << fs.fwdIatStats.getMean()     << ","
            << fs.fwdIatStats.getStdDev()   << ","
            << fs.bwdIatStats.getMean()     << ","
            << fs.bwdIatStats.getStdDev()   << ","
            << fs.label                     << "\n";
}

// =========================================================================
// FIX 2: ACTIVE AND IDLE FLOW TIMEOUT MANAGER
// =========================================================================
// Problem: Original kept every flow alive for the full 2-hour simulation.
// A 3-second DDoS burst inside a 7200-second flow produces
// Packets_Per_Sec values indistinguishable from normal traffic.
// The ML model sees a flat averaged baseline — the spike is mathematically
// erased and the anomaly is invisible.
//
// Solution: Mirror CICFlowMeter expiration rules used in CICIDS2017:
//   Idle Timeout  (15s):  No packets seen for 15s  → export and clear.
//   Active Timeout (120s): Flow alive for 120s      → export and reset.
//
// Effect: A 3-second DDoS burst now appears as its own discrete row with
// a 3-second duration and a high Packets_Per_Sec. The ML model sees
// exactly the anomalous spike it needs to learn from. Multiple rows will
// represent different temporal windows of the same attacker, giving the
// model sequential context across the 2-hour simulation.
// Scheduled every 1 second throughout the simulation.
// =========================================================================
void CheckFlowTimeouts()
{
    double currentTime         = Simulator::Now().GetSeconds();
    const double idleTimeout   = 15.0;   // seconds — mirrors CICFlowMeter
    const double activeTimeout = 120.0;  // seconds — mirrors CICFlowMeter

    auto it = flowTable.begin();
    while (it != flowTable.end()) {
        const FlowStats& fs = it->second;

        bool isIdle          = (currentTime - fs.lastPacketTime) > idleTimeout;
        bool isActiveExpired = (currentTime - fs.startTime)      > activeTimeout;

        if (isIdle || isActiveExpired) {
            // Export this temporal window to CSV
            ExportSingleFlow(it->first, it->second);

            // Remove directional IAT tracking so the next window starts fresh
            lastFwdPacketTime.erase(it->first);
            lastBwdPacketTime.erase(it->first);

            // Remove from active table — next packet on this 5-tuple starts
            // a brand new flow record with a fresh startTime
            it = flowTable.erase(it);
        } else {
            ++it;
        }
    }

    // Re-schedule — runs every second throughout the simulation
    Simulator::Schedule(Seconds(1.0), &CheckFlowTimeouts);
}

// IMPORTANT UPDATES FROM ORIGINAL CODE:
// 1. Added port extraction (srcPort, dstPort) - critical for attack classification
//    Original only had: Time, Src_IP, Dst_IP, Protocol, Packet_Size, Label
//    Problem: Cannot distinguish between attacks on different services (HTTP vs SSH)
//    Solution: Extract source and destination ports from TCP/UDP headers
//
// 2. Added TCP flags extraction - essential for detecting SYN floods, port scans
//    Problem: Original couldn't detect connection-level attacks
//    Solution: Extract and encode TCP flags (SYN, ACK, FIN, RST, etc.)
//
// 3. Added TTL (Time To Live) - helps identify spoofed packets
//    Problem: Attackers may spoof source IPs with abnormal TTL values
//    Solution: Capture TTL for anomaly detection
//
// 4. Added inter-arrival time calculation - behavioral pattern indicator
//    Problem: Original couldn't capture temporal patterns between packets
//    Solution: Track time difference between consecutive packets from same source
//
// These features are ESSENTIAL for ML models to learn attack patterns effectively
//
// BIDIRECTIONAL FLOW NORMALIZATION
// New logic to normalize flow keys so that client<->server is treated as ONE flow
// Method: Use well-known port as server, ephemeral port as client
// Fallback: If both ports >1024 or both <1024, use lexicographic IP ordering
void RxTrace(std::string context, Ptr<const Packet> packet)
{
    Ptr<Packet> p = packet->Copy();

    // Remove PPP header
    PppHeader pppHeader;
    if (!p->RemoveHeader(pppHeader)) return;

    // Extract IP header
    Ipv4Header ipv4Header;
    if (!p->RemoveHeader(ipv4Header)) return;

    std::ostringstream srcStream, dstStream;
    ipv4Header.GetSource().Print(srcStream);
    ipv4Header.GetDestination().Print(dstStream);
    std::string srcIP = srcStream.str();
    std::string dstIP = dstStream.str();

    uint8_t protocol = ipv4Header.GetProtocol();
    uint32_t packetSize = packet->GetSize();
    uint8_t ttl = ipv4Header.GetTtl();
    double timestamp = Simulator::Now().GetSeconds();

    uint16_t srcPort = 0, dstPort = 0;
    uint8_t tcpFlags = 0;

    // Extract transport layer information
    // WHY THIS IS IMPORTANT:
    // Port numbers identify which service is being targeted (HTTP=80, SSH=22, etc.)
    // This allows ML models to learn service-specific attack patterns
    if (protocol == 6) { // TCP
        TcpHeader tcpHeader;
        if (p->PeekHeader(tcpHeader)) {
            srcPort = tcpHeader.GetSourcePort();
            dstPort = tcpHeader.GetDestinationPort();
            tcpFlags = ExtractTcpFlags(packet);
        }
    } else if (protocol == 17) { // UDP
        UdpHeader udpHeader;
        if (p->PeekHeader(udpHeader)) {
            srcPort = udpHeader.GetSourcePort();
            dstPort = udpHeader.GetDestinationPort();
        }
    }

    // Calculate inter-arrival time
    // WHY THIS MATTERS:
    // Inter-arrival time (IAT) captures temporal behavior:
    // - Normal users: Variable IAT (thinking, reading, browsing)
    // - DDoS bots: Very consistent, low IAT (automated flooding)
    // - Brute force: Periodic IAT (scripted attempts)
    // ML models use IAT patterns to distinguish legitimate from malicious traffic
    // 1. Get labels for both sides to see who is talking
    std::string srcLab = GetTrafficLabel(ipv4Header.GetSource());
    std::string dstLab = GetTrafficLabel(ipv4Header.GetDestination());

    // 2. Determine the actual flow label (the 10.x side defines the class)
    std::string flowLabel;
    if (srcLab != "SERVER" && srcLab != "UNKNOWN") flowLabel = srcLab;
    else if (dstLab != "SERVER" && dstLab != "UNKNOWN") flowLabel = dstLab;
    else return; // Discard traffic not involving our nodes (10.x)

    // =========================================================================
    // FIX 3 APPLIED: packetCsv writing block removed here.
    // Original wrote every packet to CSV using std::endl (buffer flush per line).
    // Over 25 million packets this caused severe I/O throttling and produced
    // a multi-GB file that is not used by the flow-based anomaly detector.
    // The TTL variable is still extracted above as it may be useful for
    // future extension but is no longer written anywhere in this version.
    // =========================================================================

    // TWO-LEVEL DATASET APPROACH:
    // We maintain flow-level aggregations in addition to packet-level data
    // This is CRITICAL because:
    // 1. Packet-level: Good for deep learning (LSTM, CNN) - captures sequences
    // 2. Flow-level: Good for traditional ML (Random Forest, SVM) - captures aggregates
    // Research shows flow-based features often outperform packet-level for IDS::: you need to back this up with papers
    //someone might ask you why did you use ML instead of deep learning ---->>>>>>

    //  BIDIRECTIONAL FLOW KEY NORMALIZATION
    // Determine which side is client vs server based on port numbers
    // Well-known ports (1-1023) are typically servers, ephemeral ports (>1024) are clients
    std::string clientIP, serverIP;
    uint16_t clientPort, serverPort;
    bool isForward; // true if this packet is client->server

    if (dstPort < 1024 || (srcPort > 1024 && dstPort <= 1024)) {
        // dstPort is well-known (server), srcPort is ephemeral (client)
        clientIP = srcIP;
        serverIP = dstIP;
        clientPort = srcPort;
        serverPort = dstPort;
        isForward = true;
    } else if (srcPort < 1024 || (dstPort > 1024 && srcPort <= 1024)) {
        // srcPort is well-known (server), dstPort is ephemeral (client)
        clientIP = dstIP;
        serverIP = srcIP;
        clientPort = dstPort;
        serverPort = srcPort;
        isForward = false;
    } else {
        // Both ports >1024 or both <1024: use lexicographic IP ordering
        if (srcIP < dstIP) {
            clientIP = srcIP;
            serverIP = dstIP;
            clientPort = srcPort;
            serverPort = dstPort;
            isForward = true;
        } else {
            clientIP = dstIP;
            serverIP = srcIP;
            clientPort = dstPort;
            serverPort = srcPort;
            isForward = false;
        }
    }

    FlowKey fk = {clientIP, serverIP, clientPort, serverPort, protocol};
    FlowStats& fs = flowTable[fk];

    double interArrivalTime = 0.0;
    if (fs.packetCount > 0) {
        interArrivalTime = timestamp - fs.lastPacketTime;
    }

    if (fs.packetCount == 0) {
        fs.startTime = timestamp;
        fs.label = flowLabel;
    }

    fs.packetCount++;
    fs.totalBytes += packetSize;
    fs.lastPacketTime = timestamp;
    fs.tcpFlagsOR |= tcpFlags;

    // Track forward vs backward statistics separately
    // =========================================================================
    // FIX 1 APPLIED: .push_back() replaced with WelfordStats.update()
    // No values are stored. Mean and M2 accumulator are updated in-place.
    // =========================================================================
    if (isForward) {
        fs.fwdPacketCount++;
        fs.fwdBytes += packetSize;

        if (lastFwdPacketTime.find(fk) != lastFwdPacketTime.end()) {
            double fwdIAT = timestamp - lastFwdPacketTime[fk];
            fs.fwdIatStats.update(fwdIAT);
        }
        lastFwdPacketTime[fk] = timestamp;
    } else {
        fs.bwdPacketCount++;
        fs.bwdBytes += packetSize;

        if (lastBwdPacketTime.find(fk) != lastBwdPacketTime.end()) {
            double bwdIAT = timestamp - lastBwdPacketTime[fk];
            fs.bwdIatStats.update(bwdIAT);
        }
        lastBwdPacketTime[fk] = timestamp;
    }

    if (fs.packetCount > 1) {
        fs.iatStats.update(interArrivalTime);
    }
}

// --- Export Flow-Level Features ---
// FLOW-BASED FEATURES EXPLANATION:
// Flow = All packets with same 5-tuple (src IP, dst IP, src port, dst port, protocol)
//
// WHY FLOW FEATURES MATTER:
// Many attacks are only detectable at flow level, not individual packets:
// - Port scans: Many flows to different ports from same source
// - DDoS: High packet rate and bandwidth consumption per flow
// - Brute force: Repeated failed connection attempts (short flows)
// Flow features have been proven effective in research (e.g., CICIDS2017 dataset)
//
// BIDIRECTIONAL FLOW FEATURES
// Now exporting forward/backward statistics separately (like CICIDS2017)
// This dramatically improves ML model performance for attack detection
//
// =========================================================================
// FIX 2 APPLIED: ExportFlowFeatures now calls ExportSingleFlow() for any
// flows still in the table when the simulation ends (flows that were active
// right up to Simulator::Stop() and never triggered a timeout).
// The bulk of export work happens inside CheckFlowTimeouts() during the
// simulation. This function is the final sweep only.
// =========================================================================
void ExportFlowFeatures()
{
    for (const auto& entry : flowTable) {
        ExportSingleFlow(entry.first, entry.second);
    }
}

// --- Corrected Live Terminal Dashboard ---
// CRITICAL FIXES FROM ORIGINAL CODE:
//
// WRONG APPROACH IN ORIGINAL (Commented out):
// double flowThroughput = i->second.rxBytes * 8.0 / (Simulator::Now().GetSeconds() + 0.001) / 1024 / 1024;
// totalThroughput += flowThroughput;
// PROBLEM: This calculates throughput PER FLOW then sums them
// This gives INCORRECT aggregate throughput because:
// - It double-counts time (divides each flow by total sim time)
// - If 10 flows each receive 1MB in 10s, this would show 10 * 0.8Mbps = 8Mbps
// - But actual throughput is (10MB total)/(10s) = 8Mbps, which is coincidentally same
// - However, for flows of different durations, this breaks completely!
//
// CORRECT APPROACH (Implemented below):
// 1. Sum ALL received bytes across ALL flows
// 2. Divide by total elapsed time ONCE
// 3. Convert to Mbps
// This gives true aggregate network throughput
//
// SIMILARLY FOR DELAY:
// WRONG: Summing delay per flow then dividing by flow count
// CORRECT: Sum total delay across all packets, divide by total packets received
//
void MonitorProgress(double interval)
{
    std::map<FlowId, FlowMonitor::FlowStats> stats = monitor->GetFlowStats();

    double currentTime = Simulator::Now().GetSeconds();

    // Variables for calculation
    double totalRxBytes = 0;
    uint32_t totalTxPackets = 0;
    uint32_t totalRxPackets = 0;
    uint32_t totalLostPackets = 0;
    double totalDelaySum = 0;

    for (const auto& flow : stats) {
        totalRxBytes += flow.second.rxBytes;
        totalTxPackets += flow.second.txPackets;
        totalRxPackets += flow.second.rxPackets;
        totalLostPackets += flow.second.lostPackets;
        totalDelaySum += flow.second.delaySum.GetSeconds();
    }

    // CORRECT Throughput Calculation:
    // Formula: (Total Bits Received) / (Time Elapsed) = bits/second
    // Convert to Mbps: divide by 1,000,000
    // Throughput = (Total Bytes * 8) / Time / 1,000,000 for Mbps
    double throughput = 0;
    if (currentTime > 0) {
        throughput = (totalRxBytes * 8.0) / currentTime / 1000000.0; // Mbps
    }

    // CORRECT Packet Loss Calculation:
    // Formula: (Packets Lost / Packets Transmitted) * 100
    // NOT: (Lost / Received) - this is wrong!
    double packetLoss = 0;
    if (totalTxPackets > 0) {
        packetLoss = ((double)totalLostPackets / totalTxPackets) * 100.0;
    }

    // CORRECT Average Delay Calculation:
    // Formula: (Sum of All Delays) / (Total Packets Received)
    // NOT: Dividing by flow count - that would give delay per flow, not per packet
    double avgDelay = 0;
    if (totalRxPackets > 0) {
        avgDelay = (totalDelaySum / totalRxPackets) * 1000.0; // Convert to ms
    }

    // Print with std::endl (NOT \r) to create permanent record
    // Original used \r which OVERWRITES the same line repeatedly
    // Problem: You cannot analyze what you cannot see - need full history
    // Solution: Use std::endl to print each update on a NEW LINE
    // Result: 1000 seconds = 1000 lines of data visible for analysis
    std::cout << "Time: " << std::fixed << std::setprecision(1) << currentTime << "s | "
              << "T-Put: " << std::setprecision(2) << throughput << " Mbps | "
              << "Loss: " << std::setprecision(2) << packetLoss << "% | "
              << "Avg Delay: " << std::setprecision(2) << avgDelay << " ms | "
              << "Flows: " << flowTable.size() << std::endl;

    Simulator::Schedule(Seconds(interval), &MonitorProgress, interval);
}

int main(int argc, char *argv[])
{
    // --- 1. System Setup ---
    LogComponentEnable("SecurityMonitoringSimulation", LOG_LEVEL_INFO);
    LogComponentEnable("PacketSink", LOG_LEVEL_ERROR);

    // BALANCED TRAFFIC VOLUME
    // Changed from: 10 normal, 50 DDoS, 3 brute → 40 normal, 20 DDoS, 5 brute
    // Target: 60-70% normal traffic (not 1% like before)
    // Rationale: ML models need balanced training data to avoid bias toward majority class
    uint32_t nNormalNodes = 40;    // Increased from 10 (more realistic user base)
    uint32_t nDdosNodes = 20;      // Decreased from 50 (less overwhelming)
    uint32_t nBruteforceNodes = 5; // Increased from 3 (more training samples)
    double simTime = 7200.0;

    CommandLine cmd;
    cmd.AddValue("simTime", "Simulation time in seconds", simTime);
    cmd.Parse(argc, argv);

    // =========================================================================
    // FIX 3 APPLIED: packetCsv setup removed entirely.
    // Only flow_features.csv is produced. See FIX 3 note above RxTrace.
    // =========================================================================

    // CSV Setup - Flow Level Only
    // Ensure we only write headers when the file is empty if it's appending across multiple runs.
    bool writeHeaders = true;
    std::ifstream checkCsv("flow_features.csv");
    if (checkCsv.good()) {
        checkCsv.seekg(0, std::ios::end);
        if (checkCsv.tellg() > 0) {
            writeHeaders = false;
        }
    }
    checkCsv.close();

    // Open in append mode so flows append across multiple script runs and don't replace
    flowCsv.open("flow_features.csv", std::ios_base::app); 
    
    if (writeHeaders) {
        flowCsv << "Client_IP,Server_IP,Client_Port,Server_Port,Protocol,Duration,"
                << "Packet_Count,Total_Bytes,Avg_Packet_Size,Packets_Per_Sec,"
                << "Bytes_Per_Sec,Avg_IAT,Std_IAT,TCP_Flags,"
                // Bidirectional feature headers
                << "Fwd_Packet_Count,Bwd_Packet_Count,Fwd_Bytes,Bwd_Bytes,"
                << "Fwd_Avg_Packet_Size,Bwd_Avg_Packet_Size,Fwd_Packets_Per_Sec,Bwd_Packets_Per_Sec,"
                << "Fwd_Bytes_Per_Sec,Bwd_Bytes_Per_Sec,Fwd_Avg_IAT,Fwd_Std_IAT,Bwd_Avg_IAT,Bwd_Std_IAT,"
                << "Label" << std::endl;
    }

    if (!flowCsv.is_open()) {
        NS_LOG_ERROR("Cannot open flow CSV file.");
        return 1;
    }

    // --- 2. Topology Creation ---
    NodeContainer routerNode; routerNode.Create(1);
    NodeContainer victimNode; victimNode.Create(1);
    NodeContainer normalClients; normalClients.Create(nNormalNodes);
    NodeContainer ddosAttackers; ddosAttackers.Create(nDdosNodes);
    NodeContainer bruteforceAttackers; bruteforceAttackers.Create(nBruteforceNodes);

    PointToPointHelper p2p;
    p2p.SetDeviceAttribute("DataRate", StringValue("10Mbps"));
    p2p.SetChannelAttribute("Delay", StringValue("2ms"));

    // Connect Router to Victim
    NetDeviceContainer router2Victim = p2p.Install(routerNode.Get(0), victimNode.Get(0));

    // Connect Others
    NetDeviceContainer normalDevices, ddosDevices, bruteDevices;

    for (uint32_t i=0; i<nNormalNodes; ++i)
        normalDevices.Add(p2p.Install(routerNode.Get(0), normalClients.Get(i)));

    for (uint32_t i=0; i<nDdosNodes; ++i)
        ddosDevices.Add(p2p.Install(routerNode.Get(0), ddosAttackers.Get(i)));

    for (uint32_t i=0; i<nBruteforceNodes; ++i)
        bruteDevices.Add(p2p.Install(routerNode.Get(0), bruteforceAttackers.Get(i)));

    // --- 3. Internet Stack ---
    InternetStackHelper stack;
    stack.Install(routerNode);
    stack.Install(victimNode);
    stack.Install(normalClients);
    stack.Install(ddosAttackers);
    stack.Install(bruteforceAttackers);

    // --- 4. Addressing ---
    Ipv4AddressHelper address;

    // Victim
    address.SetBase("192.168.1.0", "255.255.255.252");
    Ipv4InterfaceContainer victimIP = address.Assign(router2Victim);
    Ipv4Address victimAddress = victimIP.GetAddress(1);

    // Normal: 10.1.X.X
    for (uint32_t i = 0; i < nNormalNodes; ++i) {
        std::ostringstream subnet;
        subnet << "10.1." << (i + 1) << ".0";
        address.SetBase(subnet.str().c_str(), "255.255.255.252");
        NetDeviceContainer link;
        link.Add(normalDevices.Get(2*i));
        link.Add(normalDevices.Get(2*i+1));
        address.Assign(link);
    }

    // DDoS: 10.2.X.X
    for (uint32_t i = 0; i < nDdosNodes; ++i) {
        std::ostringstream subnet;
        subnet << "10.2." << (i + 1) << ".0";
        address.SetBase(subnet.str().c_str(), "255.255.255.252");
        NetDeviceContainer link;
        link.Add(ddosDevices.Get(2*i));
        link.Add(ddosDevices.Get(2*i+1));
        address.Assign(link);
    }

    // Brute Force: 10.3.X.X
    for (uint32_t i = 0; i < nBruteforceNodes; ++i) {
        std::ostringstream subnet;
        subnet << "10.3." << (i + 1) << ".0";
        address.SetBase(subnet.str().c_str(), "255.255.255.252");
        NetDeviceContainer link;
        link.Add(bruteDevices.Get(2*i));
        link.Add(bruteDevices.Get(2*i+1));
        address.Assign(link);
    }

    Ipv4GlobalRoutingHelper::PopulateRoutingTables();

    // --- 5. Application Configuration ---
    uint16_t port = 80;

    // Victim Sinks
    PacketSinkHelper udpSink("ns3::UdpSocketFactory", InetSocketAddress(Ipv4Address::GetAny(), port));
    ApplicationContainer udpApps = udpSink.Install(victimNode.Get(0));
    udpApps.Start(Seconds(0.0));
    udpApps.Stop(Seconds(simTime));

    PacketSinkHelper tcpSink("ns3::TcpSocketFactory", InetSocketAddress(Ipv4Address::GetAny(), port));
    ApplicationContainer tcpApps = tcpSink.Install(victimNode.Get(0));
    tcpApps.Start(Seconds(0.0));
    tcpApps.Stop(Seconds(simTime));

    // Additional victim sinks for various services
    uint16_t additionalPorts[] = {22, 25, 53, 443, 3306, 5060}; // SSH, SMTP, DNS, HTTPS, MySQL, SIP
    for (uint16_t p : additionalPorts) {
        PacketSinkHelper tcpSinkMulti("ns3::TcpSocketFactory", InetSocketAddress(Ipv4Address::GetAny(), p));
        ApplicationContainer tcpAppsMulti = tcpSinkMulti.Install(victimNode.Get(0));
        tcpAppsMulti.Start(Seconds(0.0));
        tcpAppsMulti.Stop(Seconds(simTime));

        PacketSinkHelper udpSinkMulti("ns3::UdpSocketFactory", InetSocketAddress(Ipv4Address::GetAny(), p));
        ApplicationContainer udpAppsMulti = udpSinkMulti.Install(victimNode.Get(0));
        udpAppsMulti.Start(Seconds(0.0));
        udpAppsMulti.Stop(Seconds(simTime));
    }

    // ============================================================
    // DIVERSE NORMAL TRAFFIC MODELS
    // ============================================================
    // Changed from single UDP OnOff pattern to 5 distinct traffic types
    // This matches CICIDS2017 approach with realistic application mix
    // Traffic distribution per user: 40% Web, 20% Streaming, 20% Email, 10% FTP, 10% VoIP

    Ptr<UniformRandomVariable> profileSelector = CreateObject<UniformRandomVariable>();
    profileSelector->SetAttribute("Min", DoubleValue(0.0));
    profileSelector->SetAttribute("Max", DoubleValue(1.0));

    for (uint32_t i = 0; i < nNormalNodes; ++i) {
        double profile = profileSelector->GetValue();

        if (profile < 0.40) {
            // ===== 40% WEB BROWSING (HTTP/HTTPS) =====
            // Characteristics: Bursty requests, variable page sizes, think time between pages
            // Simulates user clicking links, reading content, then requesting next page
            OnOffHelper webTraffic("ns3::TcpSocketFactory", InetSocketAddress(victimAddress, 80));
            webTraffic.SetAttribute("DataRate", StringValue("200kbps"));
            webTraffic.SetAttribute("PacketSize", UintegerValue(1024));
            // Pareto on-time: Heavy-tailed distribution (some pages load fast, some slow)
            webTraffic.SetAttribute("OnTime",
                StringValue("ns3::ParetoRandomVariable[Scale=0.166667|Shape=1.5|Bound=10.0]"));
            // Exponential off-time: User reading/thinking time between page requests
            webTraffic.SetAttribute("OffTime",
                StringValue("ns3::ExponentialRandomVariable[Mean=5.0]"));
            ApplicationContainer webApp = webTraffic.Install(normalClients.Get(i));
            webApp.Start(Seconds(1.0));
            webApp.Stop(Seconds(simTime));

        } else if (profile < 0.60) {
            // ===== 20% VIDEO STREAMING (YouTube/Netflix) =====
            // Characteristics: High bandwidth, nearly constant bitrate, long duration
            // Simulates user watching video with occasional buffering pauses
            OnOffHelper streamTraffic("ns3::TcpSocketFactory", InetSocketAddress(victimAddress, 443));
            streamTraffic.SetAttribute("DataRate", StringValue("2Mbps")); // HD video quality
            streamTraffic.SetAttribute("PacketSize", UintegerValue(1400));
            // Long on-time: Continuous video playback
            streamTraffic.SetAttribute("OnTime", StringValue("ns3::ExponentialRandomVariable[Mean=30.0]"));
            // Short off-time: Brief buffering/pause
            streamTraffic.SetAttribute("OffTime", StringValue("ns3::ExponentialRandomVariable[Mean=2.0]"));
            ApplicationContainer streamApp = streamTraffic.Install(normalClients.Get(i));
            streamApp.Start(Seconds(1.0));
            streamApp.Stop(Seconds(simTime));

        } else if (profile < 0.80) {
            // ===== 20% EMAIL (SMTP/IMAP) =====
            // Characteristics: Sporadic small packets, periodic checks, occasional large attachments
            // Simulates email client checking for new messages every few minutes
            OnOffHelper emailTraffic("ns3::TcpSocketFactory", InetSocketAddress(victimAddress, 25));
            emailTraffic.SetAttribute("DataRate", StringValue("50kbps"));
            emailTraffic.SetAttribute("PacketSize", UintegerValue(512));
            // Short on-time: Quick email send/receive
            emailTraffic.SetAttribute("OnTime", StringValue("ns3::ExponentialRandomVariable[Mean=0.5]"));
            // Long off-time: Idle between email checks (300s = 5 minutes)
            emailTraffic.SetAttribute("OffTime", StringValue("ns3::ExponentialRandomVariable[Mean=300.0]"));
            ApplicationContainer emailApp = emailTraffic.Install(normalClients.Get(i));
            emailApp.Start(Seconds(1.0));
            emailApp.Stop(Seconds(simTime));

        } else if (profile < 0.90) {
            // ===== 10% FILE TRANSFER (FTP/SFTP) =====
            // Characteristics: Large bulk transfers, high bandwidth, long duration
            // Simulates user uploading/downloading files
            BulkSendHelper ftpTraffic("ns3::TcpSocketFactory", InetSocketAddress(victimAddress, 22));
            ftpTraffic.SetAttribute("MaxBytes", UintegerValue(5000000)); // 5 MB file transfer
            ftpTraffic.SetAttribute("SendSize", UintegerValue(1400));
            ApplicationContainer ftpApp = ftpTraffic.Install(normalClients.Get(i));
            ftpApp.Start(Seconds(1.0 + i * 0.1)); // Stagger start times
            ftpApp.Stop(Seconds(simTime));

        } else {
            // ===== 10% VoIP (Voice over IP) =====
            // Characteristics: Constant low bitrate, small packets, low latency requirement
            // Simulates voice call with G.711 codec (64 kbps)
            OnOffHelper voipTraffic("ns3::UdpSocketFactory", InetSocketAddress(victimAddress, 5060));
            voipTraffic.SetAttribute("DataRate", StringValue("64kbps"));
            voipTraffic.SetAttribute("PacketSize", UintegerValue(160)); // 20ms voice packet
            // Nearly constant: Voice call active periods
            voipTraffic.SetAttribute("OnTime", StringValue("ns3::ExponentialRandomVariable[Mean=10.0]"));
            // Brief silence periods (natural conversation pauses)
            voipTraffic.SetAttribute("OffTime", StringValue("ns3::ExponentialRandomVariable[Mean=0.5]"));
            ApplicationContainer voipApp = voipTraffic.Install(normalClients.Get(i));
            voipApp.Start(Seconds(1.0));
            voipApp.Stop(Seconds(simTime));
        }

        // ===== DNS QUERIES (ALL USERS) =====
        // Every user makes periodic DNS queries regardless of their primary traffic profile
        // Characteristics: Small UDP packets, frequent, short duration
        OnOffHelper dnsTraffic("ns3::UdpSocketFactory", InetSocketAddress(victimAddress, 53));
        dnsTraffic.SetAttribute("DataRate", StringValue("10kbps"));
        dnsTraffic.SetAttribute("PacketSize", UintegerValue(64)); // Typical DNS query size
        // Very short on-time: Quick query-response
        dnsTraffic.SetAttribute("OnTime", StringValue("ns3::ConstantRandomVariable[Constant=0.01]"));
        // Periodic checks: Every 30 seconds on average
        dnsTraffic.SetAttribute("OffTime", StringValue("ns3::ExponentialRandomVariable[Mean=30.0]"));
        ApplicationContainer dnsApp = dnsTraffic.Install(normalClients.Get(i));
        dnsApp.Start(Seconds(1.0));
        dnsApp.Stop(Seconds(simTime));
    }

    // ============================================================
    // REALISTIC DDOS ATTACK - SYN Flood + Connection Exhaustion
    // ============================================================
    // Real DDoS characteristics:
    // - Many short-lived flows (connection exhaustion)
    // - Random source ports (evade simple filtering)
    // - High packet rate (bandwidth saturation)
    // - Targets multiple victim ports (service disruption)
    //
    // RANDOMIZED ATTACK TIMING
    // Changed from synchronized bot activation to staggered, realistic timing
    // REDUCED INTENSITY for traffic balance
    // Changed from 1Mbps persistent flood to 200kbps (5x reduction)

    Ptr<UniformRandomVariable> portRandom = CreateObject<UniformRandomVariable>();
    portRandom->SetAttribute("Min", DoubleValue(1024.0));
    portRandom->SetAttribute("Max", DoubleValue(65535.0));

    // Individual bot activation times (not simultaneous)
    Ptr<UniformRandomVariable> botStartDelay = CreateObject<UniformRandomVariable>();
    botStartDelay->SetAttribute("Min", DoubleValue(0.0));
    botStartDelay->SetAttribute("Max", DoubleValue(15.0)); // Bots join attack over 15 seconds

    Ptr<UniformRandomVariable> burstTime = CreateObject<UniformRandomVariable>();
    burstTime->SetAttribute("Min", DoubleValue(0.0));
    burstTime->SetAttribute("Max", DoubleValue(10.0));

    // =========================================================================
    // CRITICAL FIX 2: DDOS WAVES SPREAD OUT ACROSS THE ENTIRE 2 HOURS
    // =========================================================================
    for (uint32_t i = 0; i < nDdosNodes; ++i) {
        // Each bot has unique start time (realistic botnet coordination)
        double botBaseStart = 2.0 + botStartDelay->GetValue();

        // INCREASED TO 300 WAVES TO SPAN 7200 SECONDS
        for (uint32_t wave = 0; wave < 300; ++wave) {
            uint16_t targetPort = 80;
            if (wave % 3 == 0) targetPort = 443;
            if (wave % 3 == 1) targetPort = 8080;
            if (wave % 3 == 2) targetPort = 22;

            BulkSendHelper ddosWave("ns3::TcpSocketFactory",
                                    InetSocketAddress(victimAddress, targetPort));
            ddosWave.SetAttribute("MaxBytes", UintegerValue(0));
            ddosWave.SetAttribute("SendSize", UintegerValue(1024));

            ApplicationContainer waveApp = ddosWave.Install(ddosAttackers.Get(i));

            // Randomize start time anywhere between 5 seconds and end of simulation
            Ptr<UniformRandomVariable> waveTiming = CreateObject<UniformRandomVariable>();
            waveTiming->SetAttribute("Min", DoubleValue(5.0));
            waveTiming->SetAttribute("Max", DoubleValue(simTime - 10.0));
            double startTime = waveTiming->GetValue();
            waveApp.Start(Seconds(startTime));
            waveApp.Stop(Seconds(startTime + 3.0));
        }

        OnOffHelper persistentFlood("ns3::TcpSocketFactory",
                                    InetSocketAddress(victimAddress, 80));
        persistentFlood.SetAttribute("DataRate", StringValue("200kbps"));
        persistentFlood.SetAttribute("PacketSize", UintegerValue(512));
        persistentFlood.SetAttribute("OnTime", StringValue("ns3::ExponentialRandomVariable[Mean=0.3]"));
        persistentFlood.SetAttribute("OffTime", StringValue("ns3::ExponentialRandomVariable[Mean=0.05]"));

        ApplicationContainer persistentApp = persistentFlood.Install(ddosAttackers.Get(i));
        persistentApp.Start(Seconds(5.0));
        persistentApp.Stop(Seconds(simTime));
    }

    // ============================================================
    // REALISTIC BRUTE FORCE ATTACK - Multi-Service Scanning
    // ============================================================
    // Real brute force characteristics:
    // - Tries multiple services (SSH, RDP, HTTP login, FTP, etc.)
    // - Each attempt is short-lived (login attempt = quick reject)
    // - Systematic port scanning pattern
    // - Repeated attempts with different credentials
    //
    // RANDOMIZED TIMING
    // Changed from constant 0.4s intervals to variable delays (0.3-2.5s range)
    // This makes attacks less detectable and more realistic

    // Common ports targeted in brute force attacks
    std::vector<uint16_t> bruteForcePorts = {
        22,    // SSH
        23,    // Telnet
        80,    // HTTP (web login)
        443,   // HTTPS (web login)
        3306,  // MySQL
        3389,  // RDP (Windows Remote Desktop)
        5432,  // PostgreSQL
        8080,  // Alternative HTTP
        21,    // FTP
        25     // SMTP
    };

    // =========================================================================
    // CRITICAL FIX 3: BRUTE FORCE ATTEMPTS SPREAD OUT ACROSS THE ENTIRE 2 HOURS
    // =========================================================================
    for (uint32_t i = 0; i < nBruteforceNodes; ++i) {
        // Each attacker has unique timing profile
        Ptr<UniformRandomVariable> attackerDelay = CreateObject<UniformRandomVariable>();
        attackerDelay->SetAttribute("Min", DoubleValue(0.3));
        attackerDelay->SetAttribute("Max", DoubleValue(2.5));

        for (size_t portIdx = 0; portIdx < bruteForcePorts.size(); ++portIdx) {
            uint16_t targetPort = bruteForcePorts[portIdx];

            // INCREASED TO 500 ATTEMPTS PER PORT TO SPAN 7200 SECONDS
            for (uint32_t attempt = 0; attempt < 500; ++attempt) {
                OnOffHelper loginAttempt("ns3::TcpSocketFactory",
                                        InetSocketAddress(victimAddress, targetPort));
                loginAttempt.SetAttribute("DataRate", StringValue("10kbps"));
                loginAttempt.SetAttribute("PacketSize", UintegerValue(128)); // Small login packets
                loginAttempt.SetAttribute("OnTime", StringValue("ns3::ConstantRandomVariable[Constant=0.2]"));
                loginAttempt.SetAttribute("OffTime", StringValue("ns3::ConstantRandomVariable[Constant=1.5]")); // Think time

                ApplicationContainer attemptApp = loginAttempt.Install(bruteforceAttackers.Get(i));

                // Spread attempts evenly across the 2 hours
                double baseSpacing = simTime / 500.0;
                double startTime = 1.5 + portIdx * 2.0 + (attempt * baseSpacing) + attackerDelay->GetValue();
                if (startTime < simTime - 1.0) {
                    attemptApp.Start(Seconds(startTime));
                    attemptApp.Stop(Seconds(startTime + 0.3));
                }
            }
        }

        Ptr<UniformRandomVariable> udpDelay = CreateObject<UniformRandomVariable>();
        udpDelay->SetAttribute("Min", DoubleValue(1.5));
        udpDelay->SetAttribute("Max", DoubleValue(3.0));

        // INCREASED UDP ATTEMPTS
        for (uint32_t udpAttempt = 0; udpAttempt < 1000; ++udpAttempt) {
            OnOffHelper udpBrute("ns3::UdpSocketFactory",
                                InetSocketAddress(victimAddress, 53));
            udpBrute.SetAttribute("DataRate", StringValue("50kbps"));
            udpBrute.SetAttribute("PacketSize", UintegerValue(256));
            udpBrute.SetAttribute("OnTime", StringValue("ns3::ConstantRandomVariable[Constant=0.1]"));
            udpBrute.SetAttribute("OffTime", StringValue("ns3::ConstantRandomVariable[Constant=0.5]"));

            ApplicationContainer udpApp = udpBrute.Install(bruteforceAttackers.Get(i));
            double baseSpacing = simTime / 1000.0;
            double startTime = 5.0 + (udpAttempt * baseSpacing) + udpDelay->GetValue();

            if (startTime < simTime - 1.0) {
                udpApp.Start(Seconds(startTime));
                udpApp.Stop(Seconds(startTime + 0.2));
            }
        }
    }

    // --- 6. Monitoring Hooks ---
    Config::Connect("/NodeList/0/DeviceList/*/MacRx",
        MakeCallback(&RxTrace));

    // Install FlowMonitor
    FlowMonitorHelper flowmon;
    monitor = flowmon.InstallAll();

    // Schedule Terminal Dashboard
    Simulator::Schedule(Seconds(1.0), &MonitorProgress, 1.0);

    // =========================================================================
    // FIX 2 APPLIED: Start the flow timeout manager.
    // Runs every second. Exports and clears flows idle for 15s or active 120s.
    // This is what produces discrete temporal windows instead of 2-hour averages.
    // =========================================================================
    Simulator::Schedule(Seconds(1.0), &CheckFlowTimeouts);

    // --- 7. Execution ---
    NS_LOG_INFO("------------------------------------------------");
    NS_LOG_INFO("Starting Simulation: Security Monitoring");
    NS_LOG_INFO("Duration: " << simTime << " seconds");
    NS_LOG_INFO("------------------------------------------------");

    //  NetAnim Configuration ---
    // Create animation interface for visual topology and packet flow analysis
    AnimationInterface anim("network-animation.xml");

    anim.EnablePacketMetadata(false);
    anim.SetMaxPktsPerTraceFile(2000000);

    // ===== CLEAN LAYOUT: Organized by Node Type =====

    // 1. ROUTER - Center of star topology (at grid intersection 49, 49)
    anim.SetConstantPosition(routerNode.Get(0), 49.0, 49.0);
    anim.UpdateNodeDescription(routerNode.Get(0), "Router");
    anim.UpdateNodeColor(routerNode.Get(0), 0, 0, 255); // Blue
    anim.UpdateNodeSize(routerNode.Get(0), 5.0, 5.0); // Large size for visibility

    // 2. VICTIM - Right side, on the horizontal midline
    anim.SetConstantPosition(victimNode.Get(0), 85.0, 49.0);
    anim.UpdateNodeDescription(victimNode.Get(0), "Victim-Server");
    anim.UpdateNodeColor(victimNode.Get(0), 128, 0, 128); // Purple
    anim.UpdateNodeSize(victimNode.Get(0), 4.0, 4.0);

    // 3. NORMAL CLIENTS - Top left quadrant (Green cluster)
    // Organized in an 8-column x 5-row grid
    double normalStartX = 10.0;
    double normalStartY = 10.0;
    for (uint32_t i = 0; i < normalClients.GetN(); ++i) {
        double x = normalStartX + (i % 8) * 4.0;  // 8 columns
        double y = normalStartY + (i / 8) * 4.0;  // 5 rows
        anim.SetConstantPosition(normalClients.Get(i), x, y);
        anim.UpdateNodeDescription(normalClients.Get(i), "Normal-" + std::to_string(i+1));
        anim.UpdateNodeColor(normalClients.Get(i), 0, 255, 0); // Green
        anim.UpdateNodeSize(normalClients.Get(i), 1.5, 1.5);
    }

    // 4. DDOS ATTACKERS - Bottom left quadrant (Red cluster)
    // Organized in two rows of 10
    double ddosStartX = 8.0;
    double ddosStartY = 70.0;
    for (uint32_t i = 0; i < ddosAttackers.GetN(); ++i) {
        double x = ddosStartX + (i % 10) * 3.5;  // 10 columns
        double y = ddosStartY + (i / 10) * 4.5;  // 2 rows
        anim.SetConstantPosition(ddosAttackers.Get(i), x, y);
        anim.UpdateNodeDescription(ddosAttackers.Get(i), "DDoS-" + std::to_string(i+1));
        anim.UpdateNodeColor(ddosAttackers.Get(i), 255, 0, 0); // Red
        anim.UpdateNodeSize(ddosAttackers.Get(i), 1.5, 1.5);
    }

    // 5. BRUTE FORCE ATTACKERS - Top right quadrant (Orange cluster)
    // Arranged in a slanted line to match the visual
    double bruteStartX = 65.0;
    double bruteStartY = 15.0;
    for (uint32_t i = 0; i < bruteforceAttackers.GetN(); ++i) {
        double x = bruteStartX - (i * 1.0); // Slanted slightly to the left as it goes down
        double y = bruteStartY + (i * 6.0); // Vertical spacing
        anim.SetConstantPosition(bruteforceAttackers.Get(i), x, y);
        anim.UpdateNodeDescription(bruteforceAttackers.Get(i), "Brute-" + std::to_string(i+1));
        anim.UpdateNodeColor(bruteforceAttackers.Get(i), 255, 165, 0); // Orange
        anim.UpdateNodeSize(bruteforceAttackers.Get(i), 2.0, 2.0);
    }

    // Disable packet metadata for better performance
    anim.EnablePacketMetadata(false);

    Simulator::Stop(Seconds(simTime));
    Simulator::Run();

    // Export flow-level features (final sweep for flows still active at sim end)
    NS_LOG_INFO("Exporting flow-level features...");
    ExportFlowFeatures();

    // Export FlowMonitor stats
    monitor->SerializeToXmlFile("flow-monitor-results.xml", true, true);

    Simulator::Destroy();
    if (flowCsv.is_open()) flowCsv.close();

    std::cout << "\n========================================" << std::endl;
    std::cout << "Simulation Finished." << std::endl;
    std::cout << "Files created:" << std::endl;
    std::cout << "  1. flow_features.csv        - Flow-level features (Ready for ML!)" << std::endl;
    std::cout << "  2. flow-monitor-results.xml - Aggregate stats" << std::endl;
    std::cout << "  3. network-animation.xml    - NetAnim visualisation" << std::endl;
    std::cout << "Total flows captured: " << totalFlowsExported << std::endl;
    std::cout << "========================================" << std::endl;

    return 0;
}