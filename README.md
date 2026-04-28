# SIEM Dashboard — Setup & Run Guide (WSL Ubuntu)

## 1. Install dependencies

```bash
# Di WSL Ubuntu
sudo apt update && sudo apt install -y python3-pip python3-venv protobuf-compiler

# Buat virtual environment
python3 -m venv venv
source venv/bin/activate

# Install Python packages
pip install -r requirements.txt
```

## 2. Generate kode gRPC dari .proto

```bash
# Dari root folder siem-dashboard/
bash generate_proto.sh
```

Output yang dihasilkan di `backend/generated/`:
- `siem_pb2.py`      — message classes (LogEvent, Alert, dll)
- `siem_pb2_grpc.py` — stub & servicer classes

## 3. Jalankan gRPC server

```bash
# Terminal 1
source venv/bin/activate
python -m backend.grpc_server
# → gRPC SIEM server listening on 0.0.0.0:50051
```

## 4. Jalankan agent (simulator log)

```bash
# Terminal 2
source venv/bin/activate

# Mode bidirectional (default, paling keren untuk demo)
python -m agent.agent --mode bidi --interval 0.5

# Mode unary (satu-satu)
python -m agent.agent --mode unary --interval 1

# Mode client streaming (batch)
python -m agent.agent --mode stream
```

## 5. Test langsung dengan grpc_cli (opsional)

```bash
# Install grpc_cli
sudo apt install -y grpc-cli

# Cek service yang tersedia
grpc_cli ls localhost:50051

# Panggil GetStats
grpc_cli call localhost:50051 SIEMService.GetStats "window: '5m'"
```

---

## Struktur file

```
siem-dashboard/
├── proto/
│   └── siem.proto              ← definisi semua message & service
├── backend/
│   ├── generated/
│   │   ├── siem_pb2.py         ← auto-generated (jangan edit)
│   │   └── siem_pb2_grpc.py    ← auto-generated (jangan edit)
│   └── grpc_server.py          ← implementasi LogCollector & SIEMService
├── agent/
│   └── agent.py                ← simulator agent (unary/stream/bidi)
├── generate_proto.sh
├── requirements.txt
└── README.md
```

---

## Flow data (untuk laporan)

```
Agent                     gRPC Server
  │                           │
  │── SendEvent(LogEvent) ──→ │  LogCollectorServicer.SendEvent()
  │                           │    ↓
  │←─── CollectResponse ─────│  EventStore.add_event()
  │                           │    ↓
  │   [Bidirectional mode]    │  broadcast ke SIEMService subscribers
  │──→ stream LogEvent ──────→│
  │←── stream Response ───────│

Backend/Dashboard         gRPC Server
  │                           │
  │── Subscribe(request) ───→ │  SIEMServicer.Subscribe()
  │←── stream LogEvent ───────│  (real-time push saat ada event baru)
  │                           │
  │── GetStats(request) ────→ │  SIEMServicer.GetStats()
  │←── StatsResponse ─────────│
```

---

## Konsep gRPC yang didemonstrasikan

| RPC Type | Method | Dipakai oleh |
|---|---|---|
| **Unary** | `SendEvent`, `QueryLogs`, `GetStats` | Agent → Server, Dashboard |
| **Client Streaming** | `StreamEvents` | Agent mengirim batch log |
| **Server Streaming** | `Subscribe`, `SubscribeAlerts` | Dashboard subscribe real-time |
| **Bidirectional** | `BidirectionalStream` | Agent + Server saling streaming |
