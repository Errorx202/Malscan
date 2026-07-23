"""
Behavioral Monitor
-------------------
Watches a directory in real time and flags behavior patterns typical
of ransomware: a burst of file modifications/renames/deletions in a
short time window, or files suddenly gaining unfamiliar extensions
(e.g. .locked, .encrypted).

This is a simplified educational model of how EDR (Endpoint Detection
& Response) tools spot ransomware BEHAVIOR rather than relying only
on signatures — important because new ransomware strains slip past
static/signature scans.
"""

import time
from collections import deque
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

SUSPICIOUS_EXTENSIONS = {
    ".locked", ".encrypted", ".crypt", ".enc", ".ransom",
    ".wcry", ".wncry", ".locky", ".cerber",
}

# Threshold: N filesystem events within WINDOW_SECONDS triggers an alert
EVENT_THRESHOLD = 8
WINDOW_SECONDS = 5


class RansomwareBehaviorHandler(FileSystemEventHandler):
    def __init__(self, alert_callback):
        super().__init__()
        self.alert_callback = alert_callback
        self.event_times = deque()
        self.alerted = False

    def _record_event(self, description):
        now = time.time()
        self.event_times.append(now)
        # drop events outside the sliding window
        while self.event_times and now - self.event_times[0] > WINDOW_SECONDS:
            self.event_times.popleft()

        if len(self.event_times) >= EVENT_THRESHOLD and not self.alerted:
            self.alerted = True
            self.alert_callback(
                "BURST_ACTIVITY",
                f"{len(self.event_times)} file events within "
                f"{WINDOW_SECONDS}s window — possible mass encryption/ransomware behavior."
            )

    def on_modified(self, event):
        if not event.is_directory:
            self._record_event(f"modified: {event.src_path}")

    def on_moved(self, event):
        if not event.is_directory:
            _, ext = _split_ext(event.dest_path)
            if ext.lower() in SUSPICIOUS_EXTENSIONS:
                self.alert_callback(
                    "SUSPICIOUS_EXTENSION",
                    f"File renamed to suspicious extension: {event.dest_path}"
                )
            self._record_event(f"moved: {event.src_path} -> {event.dest_path}")

    def on_deleted(self, event):
        if not event.is_directory:
            self._record_event(f"deleted: {event.src_path}")

    def on_created(self, event):
        if not event.is_directory:
            _, ext = _split_ext(event.src_path)
            if ext.lower() in SUSPICIOUS_EXTENSIONS:
                self.alert_callback(
                    "SUSPICIOUS_EXTENSION",
                    f"File created with suspicious extension: {event.src_path}"
                )
            self._record_event(f"created: {event.src_path}")


def _split_ext(path):
    import os
    return os.path.splitext(path)


def monitor_directory(path: str, duration: int, alert_callback):
    """Monitor `path` for `duration` seconds, calling alert_callback(type, message)
    whenever a suspicious pattern is detected."""
    handler = RansomwareBehaviorHandler(alert_callback)
    observer = Observer()
    observer.schedule(handler, path, recursive=True)
    observer.start()
    try:
        time.sleep(duration)
    finally:
        observer.stop()
        observer.join()
