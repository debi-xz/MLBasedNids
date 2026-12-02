import logging
import queue
import threading
import time
from config import Config
from database.models import IncidentModel

logger = logging.getLogger("nids.incident_writer")


class IncidentWriteQueue:
    """
    Bounded background SQLite writer for detected malicious incidents.

    Design properties:
    - Capacity: bounded by `maxsize` (default: Config.SQLITE_WRITE_QUEUE_MAXSIZE = 1000).
    - Overflow policy: `drop_newest` (non-blocking `put_nowait`; never stalls packet capture).
    - Error handling: structured exception logging + error counters; writer thread stays alive.
    - Shutdown flush: drains all queued writes up to `timeout` seconds before joining thread.
    """

    OVERFLOW_POLICY = "drop_newest"
    _STOP_SENTINEL = object()

    def __init__(self, maxsize=None, writer_fn=None, auto_start=True):
        self.maxsize = maxsize if maxsize is not None else Config.SQLITE_WRITE_QUEUE_MAXSIZE
        self._writer_fn = writer_fn or self._default_write
        self._queue = queue.Queue(maxsize=self.maxsize)
        self._stats_lock = threading.Lock()
        self._idle_cond = threading.Condition(self._stats_lock)

        self._enqueued_count = 0
        self._written_count = 0
        self._dropped_count = 0
        self._error_count = 0
        self._unfinished_tasks = 0
        self._last_error = None
        self._last_overflow_log_time = 0.0

        self._accepting = True
        self._thread = None

        if auto_start:
            self.start()

    @staticmethod
    def _default_write(payload):
        return IncidentModel.create(
            src_ip=payload["src_ip"],
            dst_ip=payload["dst_ip"],
            src_port=payload["src_port"],
            dst_port=payload["dst_port"],
            protocol=payload["protocol"],
            predicted_label=payload["predicted_label"],
            is_malicious=payload["is_malicious"],
            confidence=payload["confidence"],
            severity=payload["severity"],
            flow_summary=payload["flow_summary"],
        )

    def start(self):
        with self._stats_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._accepting = True
            self._thread = threading.Thread(
                target=self._worker_loop,
                name="IncidentDBWriter",
                daemon=True,
            )
            self._thread.start()

    def enqueue(self, payload, on_persisted=None):
        """
        Enqueues an incident record for asynchronous SQLite persistence.
        Never blocks the caller; drops newest record on overflow (`drop_newest`).
        Returns True if accepted into the queue, False if dropped or shutting down.
        """
        with self._stats_lock:
            if not self._accepting:
                self._dropped_count += 1
                logger.warning("Incident write rejected because queue is shutting down.")
                return False

            if self._thread is None or not self._thread.is_alive():
                # Ensure worker is running before enqueuing
                self._thread = threading.Thread(
                    target=self._worker_loop,
                    name="IncidentDBWriter",
                    daemon=True,
                )
                self._thread.start()

            try:
                self._queue.put_nowait((payload, on_persisted))
            except queue.Full:
                self._dropped_count += 1
                now = time.monotonic()
                if (
                    self._dropped_count == 1
                    or self._dropped_count % 50 == 0
                    or (now - self._last_overflow_log_time) >= 5.0
                ):
                    self._last_overflow_log_time = now
                    logger.warning(
                        "SQLite incident write queue full (capacity=%d, policy=%s). "
                        "Dropped newest incident record (total_dropped=%d).",
                        self.maxsize,
                        self.OVERFLOW_POLICY,
                        self._dropped_count,
                    )
                return False

            self._enqueued_count += 1
            self._unfinished_tasks += 1
            return True

    def _worker_loop(self):
        while True:
            item = self._queue.get()
            if item is self._STOP_SENTINEL:
                self._queue.task_done()
                break

            payload, on_persisted = item
            try:
                incident_id = self._writer_fn(payload)
                if on_persisted is not None:
                    try:
                        on_persisted(incident_id)
                    except Exception:
                        logger.exception("Error in incident on_persisted callback.")
                with self._stats_lock:
                    self._written_count += 1
            except Exception as exc:
                with self._stats_lock:
                    self._error_count += 1
                    self._last_error = f"{type(exc).__name__}: {exc}"
                logger.exception(
                    "Failed to persist incident to SQLite (total_errors=%d).",
                    self._error_count,
                )
            finally:
                self._queue.task_done()
                with self._idle_cond:
                    self._unfinished_tasks = max(0, self._unfinished_tasks - 1)
                    if self._unfinished_tasks == 0:
                        self._idle_cond.notify_all()

    def flush(self, timeout=None):
        """
        Blocks until all currently queued writes complete or `timeout` seconds elapse.
        Returns True if drained cleanly, False if timed out.
        """
        wait_timeout = timeout if timeout is not None else Config.SQLITE_WRITE_QUEUE_FLUSH_TIMEOUT
        deadline = time.monotonic() + wait_timeout
        with self._idle_cond:
            while self._unfinished_tasks > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    logger.warning(
                        "SQLite write queue flush timed out after %.2fs with %d pending task(s).",
                        wait_timeout,
                        self._unfinished_tasks,
                    )
                    return False
                self._idle_cond.wait(timeout=remaining)
        return True

    def shutdown(self, timeout=None):
        """
        Stops accepting new writes, drains already-queued items up to `timeout` seconds,
        and cleanly joins the writer thread.
        Returns True if drained and thread exited cleanly, False otherwise.
        """
        wait_timeout = timeout if timeout is not None else Config.SQLITE_WRITE_QUEUE_FLUSH_TIMEOUT
        with self._stats_lock:
            self._accepting = False
            thread = self._thread

        if thread is None or not thread.is_alive():
            return True

        start = time.monotonic()
        drained = self.flush(timeout=wait_timeout)
        remaining = max(0.05, wait_timeout - (time.monotonic() - start))

        try:
            self._queue.put(self._STOP_SENTINEL, timeout=remaining)
        except queue.Full:
            logger.warning("Could not enqueue stop sentinel before shutdown timeout.")
            return False

        remaining = max(0.05, wait_timeout - (time.monotonic() - start))
        thread.join(timeout=remaining)
        exited = not thread.is_alive()
        if not exited:
            logger.warning("IncidentDBWriter thread did not exit within %.2fs shutdown timeout.", wait_timeout)
        return drained and exited

    def get_stats(self):
        with self._stats_lock:
            return {
                "capacity": self.maxsize,
                "overflow_policy": self.OVERFLOW_POLICY,
                "pending": self._unfinished_tasks,
                "enqueued": self._enqueued_count,
                "written": self._written_count,
                "dropped": self._dropped_count,
                "errors": self._error_count,
                "last_error": self._last_error,
                "worker_alive": bool(self._thread and self._thread.is_alive()),
            }
