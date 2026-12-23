# DPI Engine - Deep Packet Inspection System


This document explains **everything** about this project - from basic networking concepts to the complete code architecture. After reading this, you should understand exactly how packets flow through the system without needing to read the code.

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [The Journey of a Packet (Simple Version)](#5-the-journey-of-a-packet-simple-version)
6. [The Journey of a Packet (Multi-threaded Version)](#6-the-journey-of-a-packet-multi-threaded-version)
7. [Deep Dive: Each Component](#7-deep-dive-each-component)
8. [How SNI Extraction Works](#8-how-sni-extraction-works)
9. [How Blocking Works](#9-how-blocking-works)
10. [Building and Running](#10-building-and-running)
11. [Understanding the Output](#11-understanding-the-output)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is a technology used to examine the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers (source/destination IP), DPI looks *inside* the packet payload.

### Real-World Uses:
- **ISPs**: Throttle or block certain applications (e.g., BitTorrent)
- **Enterprises**: Block social media on office networks
- **Parental Controls**: Block inappropriate websites
- **Security**: Detect malware or intrusion attempts

### What Our DPI Engine Does:
```
User Traffic (PCAP) → [DPI Engine] → Filtered Traffic (PCAP)
                           ↓
                    - Identifies apps (YouTube, Facebook, etc.)
                    - Blocks based on rules
                    - Generates reports
```

---

## 2. Networking Background

### The Network Stack (Layers)

When you visit a website, data travels through multiple "layers":

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** - headers wrapped inside headers:

```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IP Header (20 bytes)                                         │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20 bytes)                                    │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI                      │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection** (or "flow") is uniquely identified by 5 values:

| Field | Example | Purpose |
|-------|---------|---------|
| Source IP | 192.168.1.100 | Who is sending |
| Destination IP | 172.217.14.206 | Where it's going |
| Source Port | 54321 | Sender's application identifier |
| Destination Port | 443 | Service being accessed (443 = HTTPS) |
| Protocol | TCP (6) | TCP or UDP |

**Why is this important?** 
- All packets with the same 5-tuple belong to the same connection
- If we block one packet of a connection, we should block all of them
- This is how we "track" conversations between computers

### What is SNI?

**Server Name Indication (SNI)** is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a "Client Hello" message
2. This message includes the domain name in **plaintext** (not encrypted yet!)
3. The server uses this to know which certificate to send

```
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension:
        └── Server Name: "www.youtube.com"  ← We extract THIS!
```

**This is the key to DPI**: Even though HTTPS is encrypted, the domain name is visible in the first packet!

---

## 3. Project Overview

### What This Project Does

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│ Wireshark   │     │ DPI Engine  │     │ Output      │
│ Capture     │ ──► │             │ ──► │ PCAP        │
│ (input.pcap)│     │ - Parse     │     │ (filtered)  │
└─────────────┘     │ - Classify  │     └─────────────┘
                    │ - Block     │
                    │ - Report    │
                    └─────────────┘
```

### Two Versions

| Version | File | Use Case |
|---------|------|----------|
| Simple (Single-threaded) | `main_working.py` | Learning, small captures |
| Multi-threaded | `dpi_mt.py` | Production, large captures |

---

## 4. File Structure

```
Packet_analyzer-python/
├── dpi/                        # Shared modules
│   ├── pcap_reader.py         # PCAP file reading and writing
│   ├── packet_parser.py       # Network protocol parsing
│   ├── sni_extractor.py       # TLS/HTTP/DNS inspection
│   ├── dpi_types.py           # FiveTuple, AppType, etc.
│   ├── basic_rules.py         # Rules for main_working and dpi_mt
│   ├── rule_manager.py        # Rules for the modular engine
│   ├── connection_tracker.py  # Flow tracking (modular engine)
│   ├── load_balancer.py       # LB threads (modular engine)
│   ├── fast_path.py           # FP threads (modular engine)
│   ├── thread_safe_queue.py   # Thread-safe queue
│   ├── dpi_engine.py          # Modular engine orchestrator
│   └── compat.py              # Helpers that mimic C++ behaviour
│
├── main.py                     # Packet printer
├── main_simple.py              # Lists packets and SNIs
├── main_working.py             # ★ SIMPLE VERSION ★
├── dpi_mt.py                   # ★ MULTI-THREADED VERSION ★
├── main_dpi.py                 # Modular multi-threaded engine
├── generate_test_pcap.py       # Creates test data
├── test_dpi.pcap               # Sample capture with various traffic
└── README.md                   # This file!
```

---

## 5. The Journey of a Packet (Simple Version)

Let's trace a single packet through `main_working.py`:

### Step 1: Read PCAP File

```python
reader = PcapReader()
reader.open("capture.pcap")
```

**What happens:**
1. Open the file in binary mode
2. Read the 24-byte global header (magic number, version, etc.)
3. Verify it's a valid PCAP file

**PCAP File Format:**
```
┌────────────────────────────┐
│ Global Header (24 bytes)   │  ← Read once at start
├────────────────────────────┤
│ Packet Header (16 bytes)   │  ← Timestamp, length
│ Packet Data (variable)     │  ← Actual network bytes
├────────────────────────────┤
│ Packet Header (16 bytes)   │
│ Packet Data (variable)     │
├────────────────────────────┤
│ ... more packets ...       │
└────────────────────────────┘
```

### Step 2: Read Each Packet

```python
while (raw := reader.read_next_packet()) is not None:
    ...  # raw.data holds the packet bytes
         # raw.header holds the timestamp and length
```

**What happens:**
1. Read 16-byte packet header
2. Read N bytes of packet data (N = header.incl_len)
3. Return false when no more packets

### Step 3: Parse Protocol Headers

```python
parsed = PacketParser.parse(raw)   # None if the packet is malformed
```

**What happens (in packet_parser.py):**

```
raw.data bytes:
[0-13]   Ethernet Header
[14-33]  IP Header  
[34-53]  TCP Header
[54+]    Payload

After parsing:
parsed.src_mac  = "00:11:22:33:44:55"
parsed.dest_mac = "aa:bb:cc:dd:ee:ff"
parsed.src_ip   = "192.168.1.100"
parsed.dest_ip  = "172.217.14.206"
parsed.src_port = 54321
parsed.dest_port = 443
parsed.protocol = 6 (TCP)
parsed.has_tcp  = true
```

**Parsing the Ethernet Header (14 bytes):**
```
Bytes 0-5:   Destination MAC
Bytes 6-11:  Source MAC
Bytes 12-13: EtherType (0x0800 = IPv4)
```

**Parsing the IP Header (20+ bytes):**
```
Byte 0:      Version (4 bits) + Header Length (4 bits)
Byte 8:      TTL (Time To Live)
Byte 9:      Protocol (6=TCP, 17=UDP)
Bytes 12-15: Source IP
Bytes 16-19: Destination IP
```

**Parsing the TCP Header (20+ bytes):**
```
Bytes 0-1:   Source Port
Bytes 2-3:   Destination Port
Bytes 4-7:   Sequence Number
Bytes 8-11:  Acknowledgment Number
Byte 12:     Data Offset (header length)
Byte 13:     Flags (SYN, ACK, FIN, etc.)
```

### Step 4: Create Five-Tuple and Look Up Flow

```python
key = FiveTuple(parse_ip(parsed.src_ip), parse_ip(parsed.dest_ip),
                parsed.src_port, parsed.dest_port, parsed.protocol)

flow = flows.get(key)              # get or create
if flow is None:
    flow = flows[key] = Flow(key)
```

**What happens:**
- The flow table is a hash map: `FiveTuple → Flow`
- If this 5-tuple exists, we get the existing flow
- If not, a new flow is created
- All packets with the same 5-tuple share the same flow

### Step 5: Extract SNI (Deep Packet Inspection)

```python
# For HTTPS traffic (port 443)
if parsed.dest_port == 443 and len(payload) > 5:
    sni = SNIExtractor.extract(payload)
    if sni is not None:
        flow.sni = sni                        # "www.youtube.com"
        flow.app_type = sni_to_app_type(sni)  # AppType.YOUTUBE
```

**What happens (in sni_extractor.py):**

1. **Check if it's a TLS Client Hello:**
   ```
   Byte 0: Content Type = 0x16 (Handshake) ✓
   Byte 5: Handshake Type = 0x01 (Client Hello) ✓
   ```

2. **Navigate to Extensions:**
   ```
   Skip: Version, Random, Session ID, Cipher Suites, Compression
   ```

3. **Find SNI Extension (type 0x0000):**
   ```
   Extension Type: 0x0000 (SNI)
   Extension Length: N
   SNI List Length: M
   SNI Type: 0x00 (hostname)
   SNI Length: L
   SNI Value: "www.youtube.com"  ← FOUND!
   ```

4. **Map SNI to App Type:**
   ```python
   # In dpi/dpi_types.py
   (AppType.YOUTUBE, ("youtube", "ytimg", "youtu.be", "yt3.ggpht")),
   ```

### Step 6: Check Blocking Rules

```python
if rules.is_blocked(key.src_ip, flow.app_type, flow.sni):
    flow.blocked = True
```

**What happens:**
```python
# Check IP and app blacklists
if src_ip in self.blocked_ips or app in self.blocked_apps:
    return True

# Check domain blacklist (substring match)
return any(domain in sni for domain in self.blocked_domains)
```

### Step 7: Forward or Drop

```python
if flow.blocked:
    dropped += 1          # not written to the output
else:
    forwarded += 1
    output.write_packet(raw.header.ts_sec, raw.header.ts_usec, raw.data)
```

### Step 8: Generate Report

After processing all packets:
```python
# Count apps (done packet by packet while processing)
app_stats[flow.app_type] += 1

# Print report
for app, count in app_stats.most_common():
    ...
```

---

## 6. The Journey of a Packet (Multi-threaded Version)

The multi-threaded version (`dpi_mt.py`) adds **parallelism** for high performance:

### Architecture Overview

```
                    ┌─────────────────┐
                    │  Reader Thread  │
                    │  (reads PCAP)   │
                    └────────┬────────┘
                             │
              ┌──────────────┴──────────────┐
              │      hash(5-tuple) % 2      │
              ▼                             ▼
    ┌─────────────────┐           ┌─────────────────┐
    │  LB0 Thread     │           │  LB1 Thread     │
    │  (Load Balancer)│           │  (Load Balancer)│
    └────────┬────────┘           └────────┬────────┘
             │                             │
      ┌──────┴──────┐               ┌──────┴──────┐
      │hash % 2     │               │hash % 2     │
      ▼             ▼               ▼             ▼
┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
│FP0 Thread│ │FP1 Thread│   │FP2 Thread│ │FP3 Thread│
│(Fast Path)│ │(Fast Path)│   │(Fast Path)│ │(Fast Path)│
└─────┬────┘ └─────┬────┘   └─────┬────┘ └─────┬────┘
      │            │              │            │
      └────────────┴──────────────┴────────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │   Output Queue        │
              └───────────┬───────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │  Output Writer Thread │
              │  (writes to PCAP)     │
              └───────────────────────┘
```

### Why This Design?

1. **Load Balancers (LBs):** Distribute work across FPs
2. **Fast Paths (FPs):** Do the actual DPI processing
3. **Consistent Hashing:** Same 5-tuple always goes to same FP

**Why consistent hashing matters:**
```
Connection: 192.168.1.100:54321 → 142.250.185.206:443

Packet 1 (SYN):         hash → FP2
Packet 2 (SYN-ACK):     hash → FP2  (same FP!)
Packet 3 (Client Hello): hash → FP2  (same FP!)
Packet 4 (Data):        hash → FP2  (same FP!)

All packets of this connection go to FP2.
FP2 can track the flow state correctly.
```

### Detailed Flow

#### Step 1: Reader Thread

```python
# Main thread reads the PCAP
while (raw := reader.read_next_packet()) is not None:
    pkt = make_packet(raw)

    # Hash to select a Load Balancer
    lb_idx = five_tuple_hash(pkt.tuple) % len(lbs)

    # Push to that LB's queue
    lbs[lb_idx].queue.push(pkt)
```

#### Step 2: Load Balancer Thread

```python
def handle(self, pkt):          # LoadBalancer
    # Hash to select a Fast Path, then push to its queue
    fp_idx = five_tuple_hash(pkt.tuple) % len(self._fps)
    self._fps[fp_idx].queue.push(pkt)
```

#### Step 3: Fast Path Thread

```python
def handle(self, pkt):          # FastPath
    # Each FP has its own flow table
    flow = self._flows.get(pkt.tuple) or self._new_flow(pkt.tuple)

    # Classify (SNI extraction)
    self._classify_flow(pkt, flow)

    # Check rules, then forward or drop
    if not self._rules.is_blocked(pkt.tuple.src_ip, flow.app_type, flow.sni):
        self._output_queue.push(pkt)
```

#### Step 4: Output Writer Thread

```python
def write_output():
    while output_running.is_set() or not output_queue.empty():
        pkt = output_queue.pop(0.05)
        if pkt is not None:
            output.write_packet(pkt.ts_sec, pkt.ts_usec, pkt.data)
```

### Thread-Safe Queue

The magic that makes multi-threading work:

```python
class ThreadSafeQueue:
    def __init__(self, max_size=10000):
        self._items = deque()
        self._max_size = max_size
        self._lock = threading.Lock()
        self._not_empty = threading.Condition(self._lock)
        self._not_full = threading.Condition(self._lock)

    def push(self, item):
        with self._lock:
            while len(self._items) >= self._max_size:
                self._not_full.wait()
            self._items.append(item)
            self._not_empty.notify()      # wake a waiting consumer

    def pop(self):
        with self._lock:
            while not self._items:
                self._not_empty.wait()
            item = self._items.popleft()
            self._not_full.notify()
            return item
```

**How it works:**
- `push()`: Producer adds item, signals waiting consumers
- `pop()`: Consumer waits until item available, then takes it
- `mutex`: Only one thread can access at a time
- `condition_variable`: Efficient waiting (no busy-loop)

---

## 7. Deep Dive: Each Component

### dpi/pcap_reader.py

**Purpose:** Read network captures saved by Wireshark

**Key structures:**
```python
class PcapGlobalHeader(NamedTuple):
    magic_number: int    # 0xa1b2c3d4 identifies PCAP
    version_major: int   # Usually 2
    version_minor: int   # Usually 4
    thiszone: int
    sigfigs: int
    snaplen: int         # Max packet size captured
    network: int         # 1 = Ethernet

class PcapPacketHeader(NamedTuple):
    ts_sec: int          # Timestamp (seconds)
    ts_usec: int         # Timestamp (microseconds)
    incl_len: int        # Bytes saved in file
    orig_len: int        # Original packet size
```

**Key functions:**
- `open(filename)`: Open PCAP, validate header
- `readNextPacket(raw)`: Read next packet into buffer
- `close()`: Clean up

### dpi/packet_parser.py

**Purpose:** Extract protocol fields from raw bytes

**Key function:**
```python
class PacketParser:
    @staticmethod
    def parse(raw):
        ...  # Ethernet: MACs, EtherType
        ...  # IPv4: addresses, protocol, TTL
        ...  # TCP: ports, flags, sequence numbers
        ...  # or UDP: ports
```

**Important concepts:**

*Network Byte Order:* Network protocols use big-endian (most significant byte first). Your computer might use little-endian. We use `ntohs()` and `ntohl()` to convert:
```python
# ">" means network (big-endian) byte order
port, = struct.unpack_from(">H", data, offset)   # 16-bit
seq,  = struct.unpack_from(">I", data, offset)   # 32-bit
```

### dpi/sni_extractor.py

**Purpose:** Extract domain names from TLS and HTTP

**For TLS (HTTPS):**
```python
class SNIExtractor:
    @classmethod
    def extract(cls, payload):
        # 1. Verify TLS record header
        # 2. Verify Client Hello handshake
        # 3. Skip to extensions
        # 4. Find SNI extension (type 0x0000)
        # 5. Return the hostname, or None
        ...
```

**For HTTP:**
```python
class HTTPHostExtractor:
    @classmethod
    def extract(cls, payload):
        # 1. Verify HTTP request (GET, POST, etc.)
        # 2. Search for the "Host:" header
        # 3. Return the value up to the end of line or ":"
        ...
```

### dpi/dpi_types.py

**Purpose:** Define data structures used throughout

**FiveTuple:**
```python
class FiveTuple(NamedTuple):
    src_ip: int
    dst_ip: int
    src_port: int
    dst_port: int
    protocol: int
```

**AppType:**
```python
class AppType(IntEnum):
    UNKNOWN = 0
    HTTP = 1
    HTTPS = 2
    DNS = 3
    # ... more apps
```

**sniToAppType function:**
```python
def sni_to_app_type(sni):
    lower = ascii_lower(sni)
    for app, patterns in _SNI_PATTERNS:   # first match wins
        if any(pattern in lower for pattern in patterns):
            return app
    return AppType.HTTPS
```

---

## 8. How SNI Extraction Works

### The TLS Handshake

When you visit `https://www.youtube.com`:

```
┌──────────┐                              ┌──────────┐
│  Browser │                              │  Server  │
└────┬─────┘                              └────┬─────┘
     │                                         │
     │ ──── Client Hello ─────────────────────►│
     │      (includes SNI: www.youtube.com)    │
     │                                         │
     │ ◄─── Server Hello ───────────────────── │
     │      (includes certificate)             │
     │                                         │
     │ ──── Key Exchange ─────────────────────►│
     │                                         │
     │ ◄═══ Encrypted Data ══════════════════► │
     │      (from here on, everything is       │
     │       encrypted - we can't see it)      │
```

**We can only extract SNI from the Client Hello!**

### TLS Client Hello Structure

```
Byte 0:     Content Type = 0x16 (Handshake)
Bytes 1-2:  Version = 0x0301 (TLS 1.0)
Bytes 3-4:  Record Length

-- Handshake Layer --
Byte 5:     Handshake Type = 0x01 (Client Hello)
Bytes 6-8:  Handshake Length

-- Client Hello Body --
Bytes 9-10:  Client Version
Bytes 11-42: Random (32 bytes)
Byte 43:     Session ID Length (N)
Bytes 44 to 44+N: Session ID
... Cipher Suites ...
... Compression Methods ...

-- Extensions --
Bytes X-X+1: Extensions Length
For each extension:
    Bytes: Extension Type (2)
    Bytes: Extension Length (2)
    Bytes: Extension Data

-- SNI Extension (Type 0x0000) --
Extension Type: 0x0000
Extension Length: L
  SNI List Length: M
  SNI Type: 0x00 (hostname)
  SNI Length: K
  SNI Value: "www.youtube.com" ← THE GOAL!
```

### Our Extraction Code (Simplified)

```python
# Simplified: see dpi/sni_extractor.py for the bounds checks
if payload[0] != 0x16 or payload[5] != 0x01:   # not a Client Hello
    return None

offset = 43                                    # skip to session ID
offset += 1 + payload[offset]                  # session ID
offset += 2 + _u16(payload, offset)            # cipher suites
offset += 1 + payload[offset]                  # compression methods

end = offset + 2 + _u16(payload, offset)       # extensions
offset += 2
while offset + 4 <= end:
    ext_type = _u16(payload, offset)
    ext_len = _u16(payload, offset + 2)
    offset += 4
    if ext_type == 0x0000:                     # SNI!
        name_len = _u16(payload, offset + 3)
        return payload[offset + 5:offset + 5 + name_len].decode()
    offset += ext_len

return None                                    # SNI not found
```

---

## 9. How Blocking Works

### Rule Types

| Rule Type | Example | What it Blocks |
|-----------|---------|----------------|
| IP | `192.168.1.50` | All traffic from this source |
| App | `YouTube` | All YouTube connections |
| Domain | `tiktok` | Any SNI containing "tiktok" |

### The Blocking Flow

```
Packet arrives
      │
      ▼
┌─────────────────────────────────┐
│ Is source IP in blocked list?  │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Is app type in blocked list?   │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Does SNI match blocked domain? │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
            FORWARD
```

### Flow-Based Blocking

**Important:** We block at the *flow* level, not packet level.

```
Connection to YouTube:
  Packet 1 (SYN)           → No SNI yet, FORWARD
  Packet 2 (SYN-ACK)       → No SNI yet, FORWARD  
  Packet 3 (ACK)           → No SNI yet, FORWARD
  Packet 4 (Client Hello)  → SNI: www.youtube.com
                           → App: YOUTUBE (blocked!)
                           → Mark flow as BLOCKED
                           → DROP this packet
  Packet 5 (Data)          → Flow is BLOCKED → DROP
  Packet 6 (Data)          → Flow is BLOCKED → DROP
  ...all subsequent packets → DROP
```

**Why this approach?**
- We can't identify the app until we see the Client Hello
- Once identified, we block all future packets of that flow
- The connection will fail/timeout on the client

---

## 10. Building and Running

### Prerequisites

- **Python 3.8 or newer** (Windows, macOS or Linux)
- Standard library only: nothing to install, nothing to build

### Running

**Basic usage:**
```bash
python3 dpi_mt.py test_dpi.pcap output.pcap
```

**With blocking:**
```bash
python3 dpi_mt.py test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook
```

**Configure threads (`dpi_mt.py` and `main_dpi.py`):**
```bash
python3 dpi_mt.py input.pcap output.pcap --lbs 4 --fps 4
# Creates 4 LBs x 4 FPs per LB = 16 fast-path threads
```

**Other programs:**
```bash
python3 main.py test_dpi.pcap 10                  # print the first 10 packets
python3 main_simple.py test_dpi.pcap              # list packets and SNIs
python3 main_working.py test_dpi.pcap output.pcap # single-threaded engine
python3 main_dpi.py test_dpi.pcap output.pcap --block-domain "*.facebook.com"
```

### Creating Test Data

```bash
python3 generate_test_pcap.py
# Creates test_dpi.pcap with sample traffic
```

### Performance

Python runs one thread's code at a time (in standard builds), so the
multi-threaded engines keep the same design but gain no speed from extra
threads. `main_working.py` is the fastest choice for large captures.

---

## 11. Understanding the Output

### Sample Output

```
╔══════════════════════════════════════════════════════════════╗
║              DPI ENGINE v2.0 (Multi-threaded)                 ║
╠══════════════════════════════════════════════════════════════╣
║ Load Balancers:  2    FPs per LB:  2    Total FPs:  4        ║
╚══════════════════════════════════════════════════════════════╝

[Rules] Blocked app: YouTube
[Rules] Blocked IP: 192.168.1.50

[Reader] Processing packets...
[Reader] Done reading 77 packets

╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                        ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:                77                              ║
║ Total Bytes:                5738                              ║
║ TCP Packets:                  73                              ║
║ UDP Packets:                   4                              ║
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                    71                              ║
║ Dropped:                       6                              ║
╠══════════════════════════════════════════════════════════════╣
║ THREAD STATISTICS                                             ║
║   LB0 dispatched:             53                              ║
║   LB1 dispatched:             24                              ║
║   FP0 processed:              53                              ║
║   FP1 processed:               0                              ║
║   FP2 processed:               0                              ║
║   FP3 processed:              24                              ║
╠══════════════════════════════════════════════════════════════╣
║                   APPLICATION BREAKDOWN                       ║
╠══════════════════════════════════════════════════════════════╣
║ HTTPS                39  50.6% ##########                     ║
║ Unknown              16  20.8% ####                           ║
║ YouTube               1   1.3% # (BLOCKED)                    ║
║ DNS                   4   5.2% #                              ║
║ Facebook              3   3.9%                                ║
║ ...                                                           ║
╚══════════════════════════════════════════════════════════════╝

[Detected Domains/SNIs]
  - www.youtube.com -> YouTube
  - www.facebook.com -> Facebook
  - www.google.com -> Google
  - github.com -> GitHub
  ...
```

### What Each Section Means

| Section | Meaning |
|---------|---------|
| Configuration | Number of threads created |
| Rules | Which blocking rules are active |
| Total Packets | Packets read from input file |
| Forwarded | Packets written to output file |
| Dropped | Packets blocked (not written) |
| Thread Statistics | Work distribution across threads |
| Application Breakdown | Traffic classification results |
| Detected SNIs | Actual domain names found |

---

## 12. Extending the Project

### Ideas for Improvement

1. **Add More App Signatures**
   ```python
   # In dpi/dpi_types.py: add AppType.TWITCH, its name in _APP_NAMES,
   # and this line in _SNI_PATTERNS
   (AppType.TWITCH, ("twitch",)),
   ```

2. **Add Bandwidth Throttling**
   ```python
   # Instead of DROP, delay packets
   if should_throttle(flow):
       time.sleep(0.01)
   ```

3. **Add Live Statistics Dashboard**
   ```python
   # Separate thread printing stats every second
   def stats_thread():
       while running:
           print_stats()
           time.sleep(1)
   ```

4. **Add QUIC/HTTP3 Support**
   - QUIC uses UDP on port 443
   - SNI is in the Initial packet (encrypted differently)

5. **Add Persistent Rules**
   - Save rules to file
   - Load on startup

---

## Behaviour Kept From the C++ Version

The port reproduces these on purpose. Each is worth fixing if it matters to you.

- **Some domains are labelled Twitter/X.** The patterns `x.com` and `t.co` also
  match `netflix.com`, `microsoft.com`, `reddit.com` and others. So
  `--block-app Netflix` does not block `www.netflix.com`.
- **With 2 LBs x 2 FPs, FP1 and FP2 get no packets**, because the LB and the FP
  are chosen with the same hash.
- **Domain blocking differs between programs.** `main_working.py` and
  `dpi_mt.py` match substrings; `main_dpi.py` needs an exact name or `*.`.
- **Byte-swapped captures** produce an output file with a mixed-endian header.
- **Output packets** get their original length replaced by the captured length.
- **Packet order** in multi-threaded output can differ from the input order.

One thing is **not** kept: the C++ `main_dpi` crashed (segmentation fault) on
its first packet because a counter list was sized from an already-moved vector.
`main_dpi.py` works.

---

## Summary

This DPI engine demonstrates:

1. **Network Protocol Parsing** - Understanding packet structure
2. **Deep Packet Inspection** - Looking inside encrypted connections
3. **Flow Tracking** - Managing stateful connections
4. **Multi-threaded Architecture** - Scaling with thread pools
5. **Producer-Consumer Pattern** - Thread-safe queues

The key insight is that even HTTPS traffic leaks the destination domain in the TLS handshake, allowing network operators to identify and control application usage.

---

## Questions?

If you have questions about any part of this project, the code is well-commented and follows the same flow described in this document. Start with the simple version (`main_working.py`) to understand the concepts, then move to the multi-threaded version (`dpi_mt.py`) to see how parallelism is added.

Happy learning! 🚀
