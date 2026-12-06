from __future__ import annotations

import asyncio
import contextlib
from typing import Awaitable, Callable

from a2sv.store.database import ScanStore


class ScanScheduler:
    """Interval-based continuous monitoring loop with idempotent job locking & maintenance windows."""

    def __init__(
        self,
        store: ScanStore,
        submit_fn: Callable[[list[str], dict], Awaitable[str]],
        poll_seconds: float = 15.0,
        maintenance_windows: list[tuple[int, int]] | None = None,
    ) -> None:
        self.store = store
        self.submit_fn = submit_fn
        self.poll_seconds = poll_seconds
        # List of (start_minute_utc, end_minute_utc) e.g. [(120, 240)] = 02:00-04:00 UTC paused
        self.maintenance_windows = maintenance_windows or []
        self._stop = asyncio.Event()
        self._task: asyncio.Task | None = None
        self._claimed: set[str] = set()

    def in_maintenance_window(self) -> bool:
        import time

        mins = time.gmtime().tm_hour * 60 + time.gmtime().tm_min
        for start, end in self.maintenance_windows:
            if start <= end and start <= mins < end:
                return True
            if start > end and (mins >= start or mins < end):
                return True
        return False

    async def start(self) -> None:
        self._stop.clear()
        self._task = asyncio.create_task(self._loop(), name="a2sv-scheduler")

    async def stop(self) -> None:
        self._stop.set()
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task

    async def tick(self) -> list[str]:
        if self.in_maintenance_window():
            return []
        launched: list[str] = []
        due = await asyncio.to_thread(self.store.due_schedules)
        for job in due:
            sid = job["schedule_id"]
            if sid in self._claimed:
                continue
            self._claimed.add(sid)
            try:
                # Touch BEFORE submitting to prevent duplicate execution across workers.
                await asyncio.to_thread(self.store.touch_schedule, sid, int(job["interval_seconds"]))
                scan_id = await self.submit_fn(job["targets"], {**job["config"], "scheduled_by": sid, "acknowledge_scope": True})
                await asyncio.to_thread(
                    self.store.audit, "scheduler", "schedule.run",
                    {"schedule_id": sid, "name": job["name"], "scan_id": scan_id},
                )
                launched.append(scan_id)
            finally:
                self._claimed.discard(sid)
        return launched

    async def _loop(self) -> None:
        while not self._stop.is_set():
            with contextlib.suppress(Exception):
                await self.tick()
            with contextlib.suppress(TimeoutError, asyncio.TimeoutError):
                await asyncio.wait_for(self._stop.wait(), timeout=self.poll_seconds)
