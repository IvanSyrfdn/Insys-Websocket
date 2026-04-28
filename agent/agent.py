"""
agent.py
Simulasi log agent yang forward events ke gRPC server.
Gunakan untuk testing tanpa perlu sistem nyata.

Cara pakai:
  python -m agent.agent --host localhost --port 50051 --mode stream
"""

import asyncio
import argparse
import logging
import random
import uuid
from datetime import datetime, timezone

import grpc
from grpc import aio

from backend.generated import siem_pb2, siem_pb2_grpc

logger = logging.getLogger("agent")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [AGENT] %(message)s"
)

# ─────────────────────────────────────────────
#  Data Generator
# ─────────────────────────────────────────────

HOSTS = ["web-01", "db-01", "auth-server", "firewall", "mail-server", "api-gateway"]
SERVICES = ["sshd", "nginx", "postgresql", "kernel", "sudo", "pam", "cron"]
IPS_INTERNAL = ["10.0.0.10", "10.0.0.11", "192.168.1.5", "192.168.1.20"]
IPS_EXTERNAL = ["185.220.101.45", "45.33.32.156", "198.51.100.0", "203.0.113.42"]

LOG_TEMPLATES = [
    # Auth events
    (siem_pb2.EVENT_AUTH, siem_pb2.SEVERITY_INFO,
     "Accepted password for {user} from {src_ip} port {port}"),
    (siem_pb2.EVENT_AUTH, siem_pb2.SEVERITY_MEDIUM,
     "Failed password for {user} from {src_ip} port {port} ssh2"),
    (siem_pb2.EVENT_AUTH, siem_pb2.SEVERITY_HIGH,
     "Failed password for invalid user {user} from {src_ip} port {port}"),
    (siem_pb2.EVENT_AUTH, siem_pb2.SEVERITY_CRITICAL,
     "POSSIBLE BREAK-IN ATTEMPT! reverse mapping failed for {src_ip}"),

    # Network events
    (siem_pb2.EVENT_NETWORK, siem_pb2.SEVERITY_LOW,
     "Connection established from {src_ip}:{port} to {dst_ip}:{dst_port}"),
    (siem_pb2.EVENT_NETWORK, siem_pb2.SEVERITY_HIGH,
     "Port scan detected from {src_ip}: 50+ ports probed in 2s"),
    (siem_pb2.EVENT_NETWORK, siem_pb2.SEVERITY_CRITICAL,
     "SYN flood detected from {src_ip}: 10000 packets/s"),

    # File access
    (siem_pb2.EVENT_FILE_ACCESS, siem_pb2.SEVERITY_MEDIUM,
     "File /etc/passwd read by user {user} from {src_ip}"),
    (siem_pb2.EVENT_FILE_ACCESS, siem_pb2.SEVERITY_HIGH,
     "Unauthorized access to /etc/shadow by user {user}"),

    # System events
    (siem_pb2.EVENT_SYSTEM, siem_pb2.SEVERITY_INFO,
     "System cron job completed: /usr/sbin/logrotate"),
    (siem_pb2.EVENT_SYSTEM, siem_pb2.SEVERITY_LOW,
     "Disk usage at 85% on /dev/sda1"),

    # Intrusion
    (siem_pb2.EVENT_INTRUSION, siem_pb2.SEVERITY_CRITICAL,
     "IDS ALERT: SQL injection attempt from {src_ip} on /api/login"),
    (siem_pb2.EVENT_INTRUSION, siem_pb2.SEVERITY_HIGH,
     "IDS ALERT: XSS payload detected from {src_ip}"),
]

USERS = ["root", "admin", "ubuntu", "www-data", "postgres", "deploy"]


def make_event() -> siem_pb2.LogEvent:
    template = random.choice(LOG_TEMPLATES)
    event_type, severity, msg_tpl = template

    src_ip = random.choice(IPS_EXTERNAL + IPS_INTERNAL)
    dst_ip = random.choice(IPS_INTERNAL)
    user = random.choice(USERS)
    port = random.randint(1024, 65535)
    dst_port = random.choice([22, 80, 443, 5432, 3306, 6379])

    message = msg_tpl.format(
        user=user,
        src_ip=src_ip,
        dst_ip=dst_ip,
        port=port,
        dst_port=dst_port,
    )

    # Occasional severity bump untuk variasi
    if random.random() < 0.1:
        severity = min(severity + 1, siem_pb2.SEVERITY_CRITICAL)

    return siem_pb2.LogEvent(
        event_id=str(uuid.uuid4()),
        source_host=random.choice(HOSTS),
        source_service=random.choice(SERVICES),
        event_type=event_type,
        severity=severity,
        message=message,
        timestamp=datetime.now(timezone.utc).isoformat(),
        user=user,
        source_ip=src_ip,
        destination_ip=dst_ip,
        destination_port=dst_port,
    )


# ─────────────────────────────────────────────
#  Sending modes
# ─────────────────────────────────────────────

async def mode_unary(stub: siem_pb2_grpc.LogCollectorStub, interval: float):
    """Kirim satu event per request (Unary RPC)."""
    logger.info("Mode: UNARY — kirim satu event per request")
    while True:
        event = make_event()
        try:
            resp = await stub.SendEvent(event)
            logger.info("Sent [%s] → %s | %s",
                        siem_pb2.Severity.Name(event.severity),
                        event.source_host, resp.message)
        except grpc.aio.AioRpcError as e:
            logger.error("gRPC error: %s", e.details())
        await asyncio.sleep(interval)


async def mode_stream(stub: siem_pb2_grpc.LogCollectorStub, batch: int = 10):
    """Kirim batch events via client-side streaming."""
    logger.info("Mode: CLIENT STREAM — batch %d events per send", batch)

    async def event_generator():
        for _ in range(batch):
            yield make_event()
            await asyncio.sleep(0.05)

    while True:
        try:
            resp = await stub.StreamEvents(event_generator())
            logger.info("Batch sent → %s", resp.message)
        except grpc.aio.AioRpcError as e:
            logger.error("gRPC error: %s", e.details())
        await asyncio.sleep(2)


async def mode_bidi(stub: siem_pb2_grpc.LogCollectorStub, interval: float):
    """Bidirectional streaming — kirim dan terima response per event."""
    logger.info("Mode: BIDIRECTIONAL STREAM")

    async def event_generator():
        for _ in range(50):  # kirim 50 events, lalu reconnect
            yield make_event()
            await asyncio.sleep(interval)

    while True:
        try:
            async for resp in stub.BidirectionalStream(event_generator()):
                logger.info("ACK: %s", resp.message)
        except grpc.aio.AioRpcError as e:
            logger.error("gRPC error: %s — reconnecting in 3s", e.details())
            await asyncio.sleep(3)


# ─────────────────────────────────────────────
#  Main
# ─────────────────────────────────────────────

async def main(host: str, port: int, mode: str, interval: float):
    addr = f"{host}:{port}"
    logger.info("Connecting ke gRPC server %s ...", addr)

    async with aio.insecure_channel(addr) as channel:
        stub = siem_pb2_grpc.LogCollectorStub(channel)

        if mode == "unary":
            await mode_unary(stub, interval)
        elif mode == "stream":
            await mode_stream(stub)
        elif mode == "bidi":
            await mode_bidi(stub, interval)
        else:
            logger.error("Mode tidak dikenal: %s", mode)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SIEM Log Agent")
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=50051)
    parser.add_argument("--mode", choices=["unary", "stream", "bidi"], default="bidi")
    parser.add_argument("--interval", type=float, default=0.5,
                        help="Detik antar event (unary/bidi mode)")
    args = parser.parse_args()

    asyncio.run(main(args.host, args.port, args.mode, args.interval))
