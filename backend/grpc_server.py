"""
grpc_server.py
Server gRPC yang menerima log dari agent.
Menjalankan dua service: LogCollector (dari agent) dan SIEMService (dari backend).
"""

import asyncio
import logging
import uuid
import random  # Ditambahkan untuk simulasi agen
from datetime import datetime, timezone
from collections import defaultdict, deque
from typing import AsyncIterator

import grpc
from grpc import aio

# Import generated code (jalankan generate_proto.sh dulu)
from backend.generated import siem_pb2, siem_pb2_grpc

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("grpc_server")


# ─────────────────────────────────────────────
#  In-memory event store (ganti dengan DB di production)
# ─────────────────────────────────────────────

class EventStore:
    """Simpan events di memory, maks 10.000 events terakhir."""

    def __init__(self, maxlen: int = 10_000):
        self._events: deque[siem_pb2.LogEvent] = deque(maxlen=maxlen)
        self._stats = defaultdict(int)
        # subscribers: list of asyncio.Queue untuk broadcast
        self._subscribers: list[asyncio.Queue] = []
        self._alert_subscribers: list[asyncio.Queue] = []

    def add_event(self, event: siem_pb2.LogEvent) -> None:
        self._events.appendleft(event)
        self._stats["total"] += 1
        self._stats[f"severity_{event.severity}"] += 1
        self._stats[f"type_{event.event_type}"] += 1
        self._stats[f"host_{event.source_host}"] += 1

        # Broadcast ke semua subscriber
        for q in self._subscribers:
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                pass  # subscriber lambat, skip

        # Cek apakah perlu generate alert
        if event.severity >= siem_pb2.SEVERITY_HIGH:
            self._generate_alert(event)

    def _generate_alert(self, event: siem_pb2.LogEvent) -> None:
        alert = siem_pb2.Alert(
            alert_id=str(uuid.uuid4()),
            rule_name=self._classify_rule(event),
            severity=event.severity,
            description=f"[{siem_pb2.Severity.Name(event.severity)}] "
                        f"{event.source_host}: {event.message[:120]}",
            timestamp=datetime.now(timezone.utc).isoformat(),
            trigger_event=event,
        )
        for q in self._alert_subscribers:
            try:
                q.put_nowait(alert)
            except asyncio.QueueFull:
                pass

    def _classify_rule(self, event: siem_pb2.LogEvent) -> str:
        msg = event.message.lower()
        if "failed password" in msg or "authentication failure" in msg:
            return "BRUTE_FORCE_ATTEMPT"
        if "port scan" in msg or "nmap" in msg:
            return "PORT_SCAN_DETECTED"
        if "sudo" in msg and "incorrect" in msg:
            return "PRIVILEGE_ESCALATION_ATTEMPT"
        if event.event_type == siem_pb2.EVENT_INTRUSION:
            return "IDS_ALERT"
        return "HIGH_SEVERITY_EVENT"

    def query(
        self,
        limit: int = 100,
        min_severity: int = 0,
        source_host: str = "",
    ) -> list[siem_pb2.LogEvent]:
        results = []
        for event in self._events:
            if event.severity < min_severity:
                continue
            if source_host and event.source_host != source_host:
                continue
            results.append(event)
            if len(results) >= limit:
                break
        return results

    def get_stats(self) -> dict:
        return dict(self._stats)

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        self._subscribers.append(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        try:
            self._subscribers.remove(q)
        except ValueError:
            pass

    def subscribe_alerts(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=200)
        self._alert_subscribers.append(q)
        return q

    def unsubscribe_alerts(self, q: asyncio.Queue) -> None:
        try:
            self._alert_subscribers.remove(q)
        except ValueError:
            pass


# Singleton store (shared antara kedua servicer)
store = EventStore()

# Deklarasi CommandStore agar bisa dipakai LogCollectorServicer untuk cek threshold
class CommandStore:
    """Simpan state commands: blocked IPs, isolated hosts, acked alerts, threshold."""

    def __init__(self):
        self.blocked_ips:    dict[str, dict] = {}   # ip → {reason, duration, issued_by, ts}
        self.isolated_hosts: dict[str, dict] = {}   # hostname → {reason, issued_by, ts}
        self.acked_alerts:   dict[str, dict] = {}   # alert_id → {ack_by, note, ts}
        self.threshold: int = siem_pb2.SEVERITY_INFO
        # Broadcast queue untuk command results (dipakai WS server)
        self._cmd_subscribers: list[asyncio.Queue] = []

    def subscribe_commands(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=100)
        self._cmd_subscribers.append(q)
        return q

    def unsubscribe_commands(self, q: asyncio.Queue) -> None:
        try:
            self._cmd_subscribers.remove(q)
        except ValueError:
            pass

    def _broadcast_cmd(self, payload: dict) -> None:
        for q in self._cmd_subscribers:
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                pass

cmd_store = CommandStore()


# ─────────────────────────────────────────────
#  LogCollector Servicer (untuk Agent)
# ─────────────────────────────────────────────

class LogCollectorServicer(siem_pb2_grpc.LogCollectorServicer):
    """Menerima log events dari agent."""

    async def SendEvent(
        self,
        request: siem_pb2.LogEvent,
        context: grpc.aio.ServicerContext,
    ) -> siem_pb2.CollectResponse:
        """Unary RPC: satu event, satu respons."""
        try:
            # Pengecekan Threshold untuk Mode Unary
            if request.severity < cmd_store.threshold:
                return siem_pb2.CollectResponse(
                    accepted=False, 
                    message="DROPPED: Below Threshold"
                )

            # Assign event_id jika kosong
            if not request.event_id:
                request = siem_pb2.LogEvent(
                    **{f.name: getattr(request, f.name)
                       for f in request.DESCRIPTOR.fields
                       if f.name != "event_id"},
                    event_id=str(uuid.uuid4()),
                )

            store.add_event(request)
            logger.info(
                "Event [%s] dari %s: %s",
                siem_pb2.Severity.Name(request.severity),
                request.source_host,
                request.message[:60],
            )
            return siem_pb2.CollectResponse(accepted=True, message="OK")

        except Exception as exc:
            logger.error("SendEvent error: %s", exc)
            return siem_pb2.CollectResponse(accepted=False, message=str(exc))

    async def StreamEvents(
        self,
        request_iterator: AsyncIterator[siem_pb2.LogEvent],
        context: grpc.aio.ServicerContext,
    ) -> siem_pb2.CollectResponse:
        """Client-side streaming: agent kirim banyak events, satu respons."""
        count = 0
        dropped = 0
        try:
            async for event in request_iterator:
                # Pengecekan Threshold untuk Mode Stream
                if event.severity < cmd_store.threshold:
                    dropped += 1
                    continue
                
                store.add_event(event)
                count += 1
                
            msg = f"Diterima {count} events"
            if dropped > 0:
                msg += f" ({dropped} dibuang karena threshold)"
                
            logger.info("StreamEvents selesai: %s", msg)
            return siem_pb2.CollectResponse(
                accepted=True,
                message=msg
            )
        except Exception as exc:
            logger.error("StreamEvents error: %s", exc)
            return siem_pb2.CollectResponse(accepted=False, message=str(exc))

    async def BidirectionalStream(
        self,
        request_iterator: AsyncIterator[siem_pb2.LogEvent],
        context: grpc.aio.ServicerContext,
    ) -> AsyncIterator[siem_pb2.CollectResponse]:
        """Bidirectional streaming: agent kirim, server langsung balas per event."""
        async for event in request_iterator:
            # Pengecekan Threshold untuk Mode Bidirectional
            if event.severity < cmd_store.threshold:
                yield siem_pb2.CollectResponse(
                    accepted=False,
                    message=f"DROPPED:{event.event_id} (Dibawah Threshold)"
                )
                continue

            store.add_event(event)
            logger.info(
                "[BIDI] Event [%s] dari %s: %s",
                siem_pb2.Severity.Name(event.severity),
                event.source_host,
                event.message[:60],
            )
            yield siem_pb2.CollectResponse(
                accepted=True,
                message=f"OK:{event.event_id}"
            )


# ─────────────────────────────────────────────
#  SIEMService Servicer (untuk Backend / Dashboard)
# ─────────────────────────────────────────────

class SIEMServicer(siem_pb2_grpc.SIEMServiceServicer):
    """Menyediakan data ke backend WebSocket server atau dashboard langsung."""

    async def Subscribe(
        self,
        request: siem_pb2.SubscribeRequest,
        context: grpc.aio.ServicerContext,
    ) -> AsyncIterator[siem_pb2.LogEvent]:
        """Server-side streaming: push real-time events ke subscriber."""
        logger.info(
            "Client %s subscribe events (min_severity=%s)",
            request.client_id,
            siem_pb2.Severity.Name(request.min_severity),
        )
        q = store.subscribe()
        try:
            while True:
                if context.cancelled():
                    break
                try:
                    event = await asyncio.wait_for(q.get(), timeout=1.0)
                except asyncio.TimeoutError:
                    continue  # cek lagi apakah context masih aktif

                # Filter severity
                if event.severity < request.min_severity:
                    continue

                # Filter event type (jika ada filter)
                if request.types and event.event_type not in request.types:
                    continue

                yield event

        finally:
            store.unsubscribe(q)
            logger.info("Client %s unsubscribed", request.client_id)

    async def SubscribeAlerts(
        self,
        request: siem_pb2.SubscribeRequest,
        context: grpc.aio.ServicerContext,
    ) -> AsyncIterator[siem_pb2.Alert]:
        """Server-side streaming: push alerts ke subscriber."""
        q = store.subscribe_alerts()
        try:
            while True:
                if context.cancelled():
                    break
                try:
                    alert = await asyncio.wait_for(q.get(), timeout=1.0)
                except asyncio.TimeoutError:
                    continue
                yield alert
        finally:
            store.unsubscribe_alerts(q)

    async def QueryLogs(
        self,
        request: siem_pb2.QueryRequest,
        context: grpc.aio.ServicerContext,
    ) -> siem_pb2.QueryResponse:
        """Unary RPC: query log historis."""
        events = store.query(
            limit=request.limit or 100,
            min_severity=request.min_severity,
            source_host=request.source_host,
        )
        return siem_pb2.QueryResponse(events=events, total=len(events))

    async def GetStats(
        self,
        request: siem_pb2.StatsRequest,
        context: grpc.aio.ServicerContext,
    ) -> siem_pb2.StatsResponse:
        """Unary RPC: statistik ringkasan."""
        raw = store.get_stats()

        # Map severity counts
        def sev_count(sev_enum: int) -> int:
            return raw.get(f"severity_{sev_enum}", 0)

        # Hitung events_by_type
        events_by_type = {}
        for et in siem_pb2.EventType.values():
            count = raw.get(f"type_{et}", 0)
            if count:
                events_by_type[siem_pb2.EventType.Name(et)] = count

        # Top 10 sources
        top_sources = {
            k.replace("host_", ""): v
            for k, v in raw.items()
            if k.startswith("host_")
        }

        return siem_pb2.StatsResponse(
            total_events=raw.get("total", 0),
            critical_count=sev_count(siem_pb2.SEVERITY_CRITICAL),
            high_count=sev_count(siem_pb2.SEVERITY_HIGH),
            medium_count=sev_count(siem_pb2.SEVERITY_MEDIUM),
            low_count=sev_count(siem_pb2.SEVERITY_LOW),
            info_count=sev_count(siem_pb2.SEVERITY_INFO),
            events_by_type=events_by_type,
            top_sources=top_sources,
        )


# ─────────────────────────────────────────────
#  ControlService Servicer
# ─────────────────────────────────────────────

class ControlServicer(siem_pb2_grpc.ControlServiceServicer):
    """Menerima command dari dashboard via ws_server dan mengeksekusinya."""

    async def BlockIP(
        self,
        request: siem_pb2.BlockIPRequest,
        context: grpc.aio.ServicerContext,
    ) -> siem_pb2.CommandResponse:
        cmd_id = str(uuid.uuid4())
        ts     = datetime.now(timezone.utc).isoformat()

        cmd_store.blocked_ips[request.ip] = {
            "reason":     request.reason,
            "duration_s": request.duration_s,
            "issued_by":  request.issued_by,
            "timestamp":  ts,
        }

        msg = (f"IP {request.ip} diblokir"
               f"{f' selama {request.duration_s}s' if request.duration_s else ' permanen'}"
               f" oleh {request.issued_by}")
        logger.info("[C2] BlockIP: %s", msg)

        # Broadcast ke WS subscribers
        cmd_store._broadcast_cmd({
            "type":       "cmd_result",
            "command":    "block_ip",
            "command_id": cmd_id,
            "status":     "SUCCESS",
            "message":    msg,
            "data":       {"ip": request.ip, "duration_s": request.duration_s},
            "timestamp":  ts,
        })

        # Inject system event ke feed
        store.add_event(siem_pb2.LogEvent(
            event_id=str(uuid.uuid4()),
            source_host="siem-control",
            source_service="ControlService",
            event_type=siem_pb2.EVENT_NETWORK,
            severity=siem_pb2.SEVERITY_HIGH,
            message=f"[COMMAND] {msg}",
            timestamp=ts,
            source_ip=request.ip,
        ))

        return siem_pb2.CommandResponse(
            status=siem_pb2.CMD_SUCCESS,
            command_id=cmd_id,
            message=msg,
            timestamp=ts,
            data={"ip": request.ip, "blocked_count": str(len(cmd_store.blocked_ips))},
        )

    async def AckAlert(
        self,
        request: siem_pb2.AckAlertRequest,
        context: grpc.aio.ServicerContext,
    ) -> siem_pb2.CommandResponse:
        cmd_id = str(uuid.uuid4())
        ts     = datetime.now(timezone.utc).isoformat()

        cmd_store.acked_alerts[request.alert_id] = {
            "ack_by":    request.ack_by,
            "note":      request.note,
            "timestamp": ts,
        }

        msg = f"Alert {request.alert_id[:8]}... di-acknowledge oleh {request.ack_by}"
        logger.info("[C2] AckAlert: %s", msg)

        cmd_store._broadcast_cmd({
            "type":       "cmd_result",
            "command":    "ack_alert",
            "command_id": cmd_id,
            "status":     "SUCCESS",
            "message":    msg,
            "data":       {"alert_id": request.alert_id, "ack_by": request.ack_by},
            "timestamp":  ts,
        })

        return siem_pb2.CommandResponse(
            status=siem_pb2.CMD_SUCCESS,
            command_id=cmd_id,
            message=msg,
            timestamp=ts,
        )

    async def IsolateHost(
        self,
        request: siem_pb2.IsolateHostRequest,
        context: grpc.aio.ServicerContext,
    ) -> siem_pb2.CommandResponse:
        cmd_id = str(uuid.uuid4())
        ts     = datetime.now(timezone.utc).isoformat()

        cmd_store.isolated_hosts[request.hostname] = {
            "reason":    request.reason,
            "issued_by": request.issued_by,
            "timestamp": ts,
        }

        msg = f"Host {request.hostname} diisolasi oleh {request.issued_by}: {request.reason}"
        logger.info("[C2] IsolateHost: %s", msg)

        cmd_store._broadcast_cmd({
            "type":       "cmd_result",
            "command":    "isolate_host",
            "command_id": cmd_id,
            "status":     "SUCCESS",
            "message":    msg,
            "data":       {"hostname": request.hostname},
            "timestamp":  ts,
        })

        store.add_event(siem_pb2.LogEvent(
            event_id=str(uuid.uuid4()),
            source_host="siem-control",
            source_service="ControlService",
            event_type=siem_pb2.EVENT_SYSTEM,
            severity=siem_pb2.SEVERITY_CRITICAL,
            message=f"[COMMAND] {msg}",
            timestamp=ts,
        ))

        return siem_pb2.CommandResponse(
            status=siem_pb2.CMD_SUCCESS,
            command_id=cmd_id,
            message=msg,
            timestamp=ts,
            data={"hostname": request.hostname},
        )

    async def SetThreshold(
        self,
        request: siem_pb2.SetThresholdRequest,
        context: grpc.aio.ServicerContext,
    ) -> siem_pb2.CommandResponse:
        cmd_id = str(uuid.uuid4())
        ts     = datetime.now(timezone.utc).isoformat()

        old = cmd_store.threshold
        cmd_store.threshold = request.min_severity
        sev_name = siem_pb2.Severity.Name(request.min_severity)

        target = request.agent_id or "semua agent"
        msg = (f"Severity threshold diubah dari "
               f"{siem_pb2.Severity.Name(old)} → {sev_name} untuk {target}")
        logger.info("[C2] SetThreshold: %s", msg)

        cmd_store._broadcast_cmd({
            "type":       "cmd_result",
            "command":    "set_threshold",
            "command_id": cmd_id,
            "status":     "SUCCESS",
            "message":    msg,
            "data":       {"new_threshold": sev_name, "agent": target},
            "timestamp":  ts,
        })

        return siem_pb2.CommandResponse(
            status=siem_pb2.CMD_SUCCESS,
            command_id=cmd_id,
            message=msg,
            timestamp=ts,
            data={"threshold": sev_name},
        )

    async def RequestHeartbeat(
        self,
        request: siem_pb2.HeartbeatRequest,
        context: grpc.aio.ServicerContext,
    ) -> AsyncIterator[siem_pb2.CommandResult]:
        """Server-streaming: kirim progress heartbeat step-by-step."""
        cmd_id = str(uuid.uuid4())
        target = request.agent_id or "all-agents"
        logger.info("[C2] RequestHeartbeat ke %s", target)

        steps = [
            ("Mengirim ping ke agent",        0.4),
            ("Menunggu respons agent",         0.6),
            ("Mengumpulkan system metrics",    0.5),
            ("Memverifikasi koneksi gRPC",     0.3),
            ("Heartbeat selesai",              0.0),
        ]

        for i, (step_name, delay) in enumerate(steps):
            ts = datetime.now(timezone.utc).isoformat()
            is_done = (i == len(steps) - 1)

            # Logika simulasi respons agen yang lebih realistis
            detail_msg = f"[{i+1}/{len(steps)}] {step_name} — target: {target}"
            
            if is_done:
                if target == "all-agents":
                    alive = random.randint(4, 6) # Simulasi agen hidup
                    dead = random.randint(0, 2)  # Simulasi agen mati
                    detail_msg = f"[HASIL] Selesai. {alive} Agen merespons (HIDUP), {dead} Agen timeout (MATI)."
                else:
                    is_alive = random.choice([True, True, False]) # Simulasi spesifik agen
                    detail_msg = f"[HASIL] Selesai. Status {target}: {'HIDUP' if is_alive else 'MATI (Timeout)'}."

            result = siem_pb2.CommandResult(
                command_id=cmd_id,
                status=siem_pb2.CMD_SUCCESS if is_done else siem_pb2.CMD_PENDING,
                step=step_name,
                detail=detail_msg,
                timestamp=ts,
                done=is_done,
            )
            yield result

            # Broadcast tiap step ke WS clients
            cmd_store._broadcast_cmd({
                "type":       "cmd_progress",
                "command":    "heartbeat",
                "command_id": cmd_id,
                "step":       step_name,
                "detail":     detail_msg,
                "step_num":   i + 1,
                "total_steps":len(steps),
                "done":       is_done,
                "timestamp":  ts,
            })

            if delay:
                await asyncio.sleep(delay)


async def serve(host: str = "0.0.0.0", port: int = 50051) -> None:
    server = aio.server()

    siem_pb2_grpc.add_LogCollectorServicer_to_server(LogCollectorServicer(), server)
    siem_pb2_grpc.add_SIEMServiceServicer_to_server(SIEMServicer(), server)
    siem_pb2_grpc.add_ControlServiceServicer_to_server(ControlServicer(), server)

    listen_addr = f"{host}:{port}"
    server.add_insecure_port(listen_addr)

    logger.info("gRPC SIEM server listening on %s", listen_addr)
    await server.start()

    try:
        await server.wait_for_termination()
    except KeyboardInterrupt:
        logger.info("Shutting down gRPC server...")
        await server.stop(grace=5)


if __name__ == "__main__":
    asyncio.run(serve())