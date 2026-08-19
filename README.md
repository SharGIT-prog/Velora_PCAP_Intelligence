# Smart PCAP Network Analyzer

A web-based cybersecurity tool that converts raw **PCAP network captures** into clear, visual, and human-readable network activity insights.

## Overview

Smart PCAP Network Analyzer helps users understand network traffic without manually examining thousands of packets.

The application analyzes PCAP files to identify domains, protocols, connections, background traffic, and third-party services. It combines packet-level evidence with simple explanations and interactive visualizations.

## Features

- Upload `.pcap` files through a web interface
- Detect user-facing websites and domains
- Extract domains using DNS, TLS SNI, HTTP Host headers, and IP mappings
- Detect potential background or "ghost" sessions
- Filter common CDN, analytics, advertising, and infrastructure traffic
- Analyze DNS, ARP, TCP, TLS/HTTPS, UDP/QUIC, and ICMP
- Display packet statistics and session timelines
- Visualize protocol flows
- Identify third-party and interconnected services
- Inspect individual packet evidence
- Provide beginner-friendly explanations of networking concepts

## Tech Stack

- Python
- Scapy
- Flask
- JavaScript
- HTML5
- CSS3
- REST API / JSON
- PCAP

## Installation

### 1. Clone the Repository

```bash
git clone <your-repository-url>
cd <project-folder>
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

Activate it:

**Windows:**

```bash
venv\Scripts\activate
```

**Linux/macOS:**

```bash
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install flask flask-cors scapy
```

## Running the Application

Start the Flask server:

```bash
python app.py
```

Open the application in your browser:

```text
http://localhost:5000
```

Upload a `.pcap` file to begin the analysis.

## How It Works

1. The user uploads a PCAP file.
2. Scapy reads and processes the captured packets.
3. DNS responses are used to map IP addresses to domains.
4. TLS SNI and HTTP Host headers are used to identify additional domains.
5. Domains are classified as user-facing or infrastructure/background services.
6. Packets are grouped into website sessions.
7. The application analyzes the protocols involved.
8. Results are displayed through timelines, flow diagrams, dependency lists, and packet logs.

## Target Users

- Cybersecurity students
- Networking students
- Security analysts
- Network administrators
- Developers
- Cybersecurity educators

## Future Improvements

- Support for PCAPNG files
- Real-time traffic analysis
- Threat and anomaly detection
- GeoIP visualization
- Traffic and bandwidth graphs
- More accurate session correlation
- Complete extraction of packet-header fields
- PDF/HTML report generation
- Machine-learning-based traffic classification

## Project Goal

The goal of Smart PCAP Network Analyzer is to bridge the gap between **raw packet captures and human understanding**.

> **Turning raw network packets into clear, actionable insights.**

