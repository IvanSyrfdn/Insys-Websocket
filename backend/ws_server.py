"""
ws_server.py
WebSocket server — jembatan antara gRPC SIEMService/ControlService dan browser.

Alur data:
  gRPC SIEMService (stream LogEvent/Alert)  ──→  broadcast ke WS clients
  Browser  ──→  WebSocket command  ──→  gRPC ControlService  ──→  hasil ke browser

Cara jalankan:
  python -m backend.ws_server
"""

import asyncio
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Optional

import grpc
from grpc import aio
import websockets
from websockets.server import WebSocketServerProtocol

from backend.generated import siem_pb2, siem_pb2_grpc
from backend.grpc_server import cmd_store   # akses command store langsung

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [WS] %(message)s"
)
logger = logging.getLogger("ws_server")

# ─────────────────────────────────────────────
#  Config
# ─────────────────────────────────────────────

GRPC_HOST = "localhost"
GRPC_PORT = 50051
WS_HOST   = "0.0.0.0"
WS_PORT   = 8765


# ─────────────────────────────────────────────
#  Serializers: proto → dict → JSON
# ─────────────────────────────────────────────

def severity_name(val: int) -> str:
    return siem_pb2.Severity.Name(val)

def event_type_name(val: int) -> str:
    return siem_pb2.EventType.Name(val)

def event_to_dict(event: siem_pb2.LogEvent) -> dict:
    return {
        "type":             "event",
        "event_id":         event.event_id,
        "source_host":      event.source_host,
        "source_service":   event.source_service,
        "event_type":       event_type_name(event.event_type),
        "severity":         severity_name(event.severity),
        "severity_level":   event.severity,          # angka, untuk sorting/filter di FE
        "message":          event.message,
        "timestamp":        event.timestamp,
        "user":             event.user,
        "source_ip":        event.source_ip,
        "destination_ip":   event.destination_ip,
        "destination_port": event.destination_port,
        "extra":            dict(event.extra),
    }

def alert_to_dict(alert: siem_pb2.Alert) -> dict:
    return {
        "type":        "alert",
        "alert_id":    alert.alert_id,
        "rule_name":   alert.rule_name,
        "severity":    severity_name(alert.severity),
        "severity_level": alert.severity,
        "description": alert.description,
        "timestamp":   alert.timestamp,
        "trigger_event": event_to_dict(alert.trigger_event),
    }

def stats_to_dict(stats: siem_pb2.StatsResponse) -> dict:
    return {
        "type":           "stats",
        "total_events":   stats.total_events,
        "critical_count": stats.critical_count,
        "high_count":     stats.high_count,
        "medium_count":   stats.medium_count,
        "low_count":      stats.low_count,
        "info_count":     stats.info_count,
        "events_by_type": dict(stats.events_by_type),
        "top_sources":    dict(stats.top_sources),
        "timestamp":      datetime.now(timezone.utc).isoformat(),
    }


# ─────────────────────────────────────────────
#  Client Room Manager
# ─────────────────────────────────────────────

class ClientManager:
    """
    Manage koneksi WebSocket aktif.
    Support filter per-client: severity dan event_type.
    """

    def __init__(self):
        # client_id → {"ws": WebSocket, "min_severity": int, "types": set}
        self._clients: dict[str, dict] = {}
        self._lock = asyncio.Lock()

    async def register(
        self,
        ws: WebSocketServerProtocol,
        min_severity: int = siem_pb2.SEVERITY_INFO,
        types: Optional[set] = None,
    ) -> str:
        client_id = str(uuid.uuid4())[:8]
        async with self._lock:
            self._clients[client_id] = {
                "ws":           ws,
                "min_severity": min_severity,
                "types":        types or set(),
            }
        logger.info("Client %s terhubung (total: %d)", client_id, len(self._clients))
        return client_id

    async def unregister(self, client_id: str) -> None:
        async with self._lock:
            self._clients.pop(client_id, None)
        logger.info("Client %s terputus (total: %d)", client_id, len(self._clients))

    async def update_filter(
        self,
        client_id: str,
        min_severity: Optional[int] = None,
        types: Optional[set] = None,
    ) -> None:
        async with self._lock:
            if client_id not in self._clients:
                return
            if min_severity is not None:
                self._clients[client_id]["min_severity"] = min_severity
            if types is not None:
                self._clients[client_id]["types"] = types

    async def broadcast(self, payload: dict) -> None:
        """Kirim payload ke semua client yang cocok dengan filternya."""
        msg      = json.dumps(payload)
        msg_type = payload.get("type", "")

        # Tipe ini bypass filter — dikirim ke semua client tanpa cek severity
        UNFILTERED = {"stats", "cmd_result", "cmd_progress", "connected", "pong"}

        sev_level = payload.get("severity_level", 0)
        raw_type  = payload.get("event_type", "")
        if msg_type == "alert":
            raw_type = payload.get("trigger_event", {}).get("event_type", "")

        dead = []
        async with self._lock:
            clients = list(self._clients.items())

        for client_id, info in clients:
            if msg_type not in UNFILTERED:
                # Filter severity & type hanya untuk event/alert
                if sev_level < info["min_severity"]:
                    continue
                if info["types"] and raw_type not in info["types"]:
                    continue
            try:
                await info["ws"].send(msg)
            except websockets.exceptions.ConnectionClosed:
                dead.append(client_id)

        for cid in dead:
            await self.unregister(cid)

    async def send_to(self, client_id: str, payload: dict) -> None:
        """Kirim pesan langsung ke satu client."""
        async with self._lock:
            info = self._clients.get(client_id)
        if info:
            try:
                await info["ws"].send(json.dumps(payload))
            except websockets.exceptions.ConnectionClosed:
                await self.unregister(client_id)

    @property
    def count(self) -> int:
        return len(self._clients)


manager = ClientManager()


# ─────────────────────────────────────────────
#  gRPC Subscriber Tasks
# ─────────────────────────────────────────────

async def grpc_event_subscriber(channel: aio.Channel) -> None:
    """Subscribe ke LogEvent stream dari gRPC, broadcast ke WS clients."""
    stub = siem_pb2_grpc.SIEMServiceStub(channel)
    req = siem_pb2.SubscribeRequest(
        client_id="ws-server-events",
        min_severity=siem_pb2.SEVERITY_INFO,
    )
    logger.info("Subscribing ke gRPC event stream...")

    while True:
        try:
            async for event in stub.Subscribe(req):
                payload = event_to_dict(event)
                await manager.broadcast(payload)
        except grpc.aio.AioRpcError as e:
            logger.warning("gRPC event stream putus: %s — retry 3s", e.details())
            await asyncio.sleep(3)


async def grpc_alert_subscriber(channel: aio.Channel) -> None:
    """Subscribe ke Alert stream dari gRPC, broadcast ke WS clients."""
    stub = siem_pb2_grpc.SIEMServiceStub(channel)
    req = siem_pb2.SubscribeRequest(
        client_id="ws-server-alerts",
        min_severity=siem_pb2.SEVERITY_HIGH,
    )
    logger.info("Subscribing ke gRPC alert stream...")

    while True:
        try:
            async for alert in stub.SubscribeAlerts(req):
                payload = alert_to_dict(alert)
                await manager.broadcast(payload)
        except grpc.aio.AioRpcError as e:
            logger.warning("gRPC alert stream putus: %s — retry 3s", e.details())
            await asyncio.sleep(3)


async def stats_broadcaster(channel: aio.Channel, interval: int = 5) -> None:
    """Kirim stats ringkasan ke semua client setiap `interval` detik."""
    stub = siem_pb2_grpc.SIEMServiceStub(channel)

    while True:
        await asyncio.sleep(interval)
        if manager.count == 0:
            continue
        try:
            stats = await stub.GetStats(siem_pb2.StatsRequest(window="5m"))
            await manager.broadcast(stats_to_dict(stats))
        except grpc.aio.AioRpcError as e:
            logger.warning("GetStats error: %s", e.details())


async def cmd_result_broadcaster() -> None:
    """
    Subscribe ke cmd_store command results dan broadcast ke semua WS clients.
    Ini yang membuat command result dari gRPC ControlService sampai ke browser
    tanpa browser perlu polling.
    """
    q = cmd_store.subscribe_commands()
    logger.info("Command result broadcaster started")
    try:
        while True:
            try:
                payload = await asyncio.wait_for(q.get(), timeout=1.0)
                await manager.broadcast(payload)
            except asyncio.TimeoutError:
                continue
    finally:
        cmd_store.unsubscribe_commands(q)


# ─────────────────────────────────────────────
#  WebSocket Handler (per koneksi browser)
# ─────────────────────────────────────────────

async def ws_handler(ws: WebSocketServerProtocol) -> None:
    """
    Handle satu koneksi browser.

    Protokol pesan dari browser (JSON):
      {"action": "set_filter", "min_severity": 3, "types": ["EVENT_AUTH"]}
      {"action": "get_history", "limit": 50, "min_severity": 2}
      {"action": "get_stats"}
      {"action": "ping"}

      -- Command & Control (trigger gRPC ControlService) --
      {"action": "block_ip",       "ip": "1.2.3.4", "reason": "...", "duration_s": 3600}
      {"action": "ack_alert",      "alert_id": "...", "note": "..."}
      {"action": "isolate_host",   "hostname": "web-01", "reason": "..."}
      {"action": "set_threshold",  "min_severity": 3, "agent_id": ""}
      {"action": "heartbeat",      "agent_id": "web-01"}
    """
    client_id = await manager.register(ws)

    # Kirim pesan selamat datang
    await ws.send(json.dumps({
        "type":      "connected",
        "client_id": client_id,
        "message":   "Terhubung ke SIEM WebSocket server",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }))

    # Ambil channel gRPC dari closure (di-inject saat server start)
    grpc_channel = ws.ws_server._grpc_channel  # type: ignore

    try:
        async for raw_msg in ws:
            try:
                msg = json.loads(raw_msg)
            except json.JSONDecodeError:
                await ws.send(json.dumps({"type": "error", "message": "JSON tidak valid"}))
                continue

            action = msg.get("action", "")

            # ── set_filter ──────────────────────────────────
            if action == "set_filter":
                min_sev = msg.get("min_severity", siem_pb2.SEVERITY_INFO)
                types   = set(msg.get("types", []))
                await manager.update_filter(client_id, min_severity=min_sev, types=types)
                await ws.send(json.dumps({
                    "type":    "filter_updated",
                    "min_severity": min_sev,
                    "types":   list(types),
                }))

            # ── get_history ──────────────────────────────────
            elif action == "get_history":
                stub  = siem_pb2_grpc.SIEMServiceStub(grpc_channel)
                limit = min(msg.get("limit", 50), 200)
                
                # Tarik lebih banyak data riwayat dari gRPC server (misal 200)
                # karena sebagian datanya nanti akan dibuang oleh filter tipe di bawah.
                resp  = await stub.QueryLogs(siem_pb2.QueryRequest(
                    limit=200, 
                    min_severity=msg.get("min_severity", 0),
                ))
                
                req_types = set(msg.get("types", []))
                events = []
                
                for e in resp.events:
                    e_dict = event_to_dict(e)
                    
                    # Jika tipe event tidak ada di daftar checkbox yang aktif, skip/buang
                    if req_types and e_dict["event_type"] not in req_types:
                        continue
                        
                    events.append(e_dict)
                    
                    # Berhenti memproses jika jumlah yang lolos filter sudah mencapai 50
                    if len(events) >= limit:
                        break

                await ws.send(json.dumps({
                    "type":   "history",
                    "events": events,
                    "total":  resp.total,
                }))

            # ── get_stats ────────────────────────────────────
            elif action == "get_stats":
                stub  = siem_pb2_grpc.SIEMServiceStub(grpc_channel)
                stats = await stub.GetStats(siem_pb2.StatsRequest(window="5m"))
                await ws.send(json.dumps(stats_to_dict(stats)))

            # ── ping ─────────────────────────────────────────
            elif action == "ping":
                await ws.send(json.dumps({
                    "type":      "pong",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "clients":   manager.count,
                }))

            # ════════════════════════════════════════════════
            #  COMMAND & CONTROL — semua trigger gRPC ControlService
            # ════════════════════════════════════════════════

            # ── block_ip ─────────────────────────────────────
            elif action == "block_ip":
                ip = msg.get("ip", "").strip()
                if not ip:
                    await ws.send(json.dumps({"type": "error", "message": "IP wajib diisi"}))
                    continue
                ctrl = siem_pb2_grpc.ControlServiceStub(grpc_channel)
                resp = await ctrl.BlockIP(siem_pb2.BlockIPRequest(
                    ip=ip,
                    reason=msg.get("reason", "Manual block dari dashboard"),
                    duration_s=int(msg.get("duration_s", 0)),
                    issued_by=client_id,
                ))
                await ws.send(json.dumps({
                    "type":       "cmd_ack",
                    "action":     "block_ip",
                    "command_id": resp.command_id,
                    "status":     siem_pb2.CommandStatus.Name(resp.status),
                    "message":    resp.message,
                    "timestamp":  resp.timestamp,
                }))

            # ── ack_alert ─────────────────────────────────────
            elif action == "ack_alert":
                alert_id = msg.get("alert_id", "")
                if not alert_id:
                    await ws.send(json.dumps({"type": "error", "message": "alert_id wajib diisi"}))
                    continue
                ctrl = siem_pb2_grpc.ControlServiceStub(grpc_channel)
                resp = await ctrl.AckAlert(siem_pb2.AckAlertRequest(
                    alert_id=alert_id,
                    ack_by=client_id,
                    note=msg.get("note", ""),
                ))
                await ws.send(json.dumps({
                    "type":       "cmd_ack",
                    "action":     "ack_alert",
                    "alert_id":   alert_id,
                    "command_id": resp.command_id,
                    "status":     siem_pb2.CommandStatus.Name(resp.status),
                    "message":    resp.message,
                    "timestamp":  resp.timestamp,
                }))

            # ── isolate_host ──────────────────────────────────
            elif action == "isolate_host":
                hostname = msg.get("hostname", "").strip()
                if not hostname:
                    await ws.send(json.dumps({"type": "error", "message": "hostname wajib diisi"}))
                    continue
                ctrl = siem_pb2_grpc.ControlServiceStub(grpc_channel)
                resp = await ctrl.IsolateHost(siem_pb2.IsolateHostRequest(
                    hostname=hostname,
                    reason=msg.get("reason", "Manual isolasi dari dashboard"),
                    issued_by=client_id,
                ))
                await ws.send(json.dumps({
                    "type":       "cmd_ack",
                    "action":     "isolate_host",
                    "command_id": resp.command_id,
                    "status":     siem_pb2.CommandStatus.Name(resp.status),
                    "message":    resp.message,
                    "timestamp":  resp.timestamp,
                }))

            # ── set_threshold ─────────────────────────────────
            elif action == "set_threshold":
                ctrl = siem_pb2_grpc.ControlServiceStub(grpc_channel)
                resp = await ctrl.SetThreshold(siem_pb2.SetThresholdRequest(
                    agent_id=msg.get("agent_id", ""),
                    min_severity=int(msg.get("min_severity", siem_pb2.SEVERITY_INFO)),
                ))
                await ws.send(json.dumps({
                    "type":       "cmd_ack",
                    "action":     "set_threshold",
                    "command_id": resp.command_id,
                    "status":     siem_pb2.CommandStatus.Name(resp.status),
                    "message":    resp.message,
                    "timestamp":  resp.timestamp,
                }))

            # ── heartbeat ─────────────────────────────────────
            elif action == "heartbeat":
                ctrl    = siem_pb2_grpc.ControlServiceStub(grpc_channel)
                agent   = msg.get("agent_id", "")
                # Kirim notif awal ke client ini
                await ws.send(json.dumps({
                    "type":    "cmd_ack",
                    "action":  "heartbeat",
                    "status":  "PENDING",
                    "message": f"Memulai heartbeat ke {agent or 'semua agent'}...",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }))
                # Streaming progress (server-streaming gRPC)
                async for result in ctrl.RequestHeartbeat(
                    siem_pb2.HeartbeatRequest(agent_id=agent)
                ):
                    await ws.send(json.dumps({
                        "type":       "cmd_progress",
                        "command":    "heartbeat",
                        "command_id": result.command_id,
                        "step":       result.step,
                        "detail":     result.detail,
                        "done":       result.done,
                        "status":     siem_pb2.CommandStatus.Name(result.status),
                        "timestamp":  result.timestamp,
                    }))

            else:
                await ws.send(json.dumps({
                    "type":    "error",
                    "message": f"Action tidak dikenal: {action}",
                }))

    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        await manager.unregister(client_id)


# ─────────────────────────────────────────────
#  Server Bootstrap
# ─────────────────────────────────────────────

async def serve() -> None:
    grpc_addr = f"{GRPC_HOST}:{GRPC_PORT}"
    logger.info("Membuka koneksi ke gRPC server %s ...", grpc_addr)

    async with aio.insecure_channel(grpc_addr) as grpc_channel:
        # Inject channel ke server object agar bisa dipakai di ws_handler
        class SIEMWebSocketServer(websockets.WebSocketServer):
            pass

        # Patch: simpan channel di server object
        async def patched_handler(ws: WebSocketServerProtocol) -> None:
            ws.ws_server._grpc_channel = grpc_channel
            await ws_handler(ws)

        # Start background tasks
        event_task = asyncio.create_task(grpc_event_subscriber(grpc_channel))
        alert_task = asyncio.create_task(grpc_alert_subscriber(grpc_channel))
        stats_task = asyncio.create_task(stats_broadcaster(grpc_channel, interval=5))
        cmd_task   = asyncio.create_task(cmd_result_broadcaster())   # ← C2 results

        # Start WebSocket server
        async with websockets.serve(patched_handler, WS_HOST, WS_PORT) as ws_server:
            ws_server._grpc_channel = grpc_channel  # inject ke server
            logger.info("WebSocket server listening on ws://%s:%d", WS_HOST, WS_PORT)

            try:
                await asyncio.gather(event_task, alert_task, stats_task, cmd_task)
            except KeyboardInterrupt:
                logger.info("Shutting down WebSocket server...")
            finally:
                event_task.cancel()
                alert_task.cancel()
                stats_task.cancel()


if __name__ == "__main__":
    asyncio.run(serve())