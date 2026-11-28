"""SQLite history: which vulnerabilities are new, resolved or still pending per image."""
import datetime as dt
import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    image TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    passed INTEGER NOT NULL,
    counts TEXT NOT NULL,
    excepted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS findings (
    image TEXT NOT NULL,
    vuln_key TEXT NOT NULL,
    vuln_id TEXT NOT NULL,
    package TEXT NOT NULL,
    severity TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    resolved_at TEXT,
    PRIMARY KEY (image, vuln_key)
);
"""


def _now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


class History:
    def __init__(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def record(self, image, active, excepted_count, counts, passed):
        """Store a scan and return {'new': [...], 'resolved': [...], 'pending': n}."""
        now = _now()
        current = {f.key: f for f in active}
        rows = self.db.execute(
            "SELECT vuln_key, vuln_id, package, severity FROM findings WHERE image=? AND resolved_at IS NULL",
            (image,),
        ).fetchall()
        open_keys = {r[0]: r for r in rows}

        new = [f for k, f in current.items() if k not in open_keys]
        resolved = [{"vuln_id": r[1], "package": r[2], "severity": r[3]}
                    for k, r in open_keys.items() if k not in current]

        for f in active:
            self.db.execute(
                """INSERT INTO findings (image, vuln_key, vuln_id, package, severity, first_seen, last_seen, resolved_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
                   ON CONFLICT(image, vuln_key) DO UPDATE SET
                       last_seen=excluded.last_seen, severity=excluded.severity, resolved_at=NULL""",
                (image, f.key, f.vuln_id, f.package, f.severity, now, now),
            )
        for k in open_keys:
            if k not in current:
                self.db.execute(
                    "UPDATE findings SET resolved_at=? WHERE image=? AND vuln_key=?", (now, image, k)
                )
        self.db.execute(
            "INSERT INTO scans (image, scanned_at, passed, counts, excepted) VALUES (?, ?, ?, ?, ?)",
            (image, now, int(passed), json.dumps(counts), excepted_count),
        )
        self.db.commit()
        return {"new": new, "resolved": resolved, "pending": len(current)}

    def summary(self, since):
        """Per image: latest scan result plus how many findings were found/resolved since `since`."""
        since_s = since.replace(microsecond=0).isoformat()
        out = []
        images = [r[0] for r in self.db.execute(
            "SELECT DISTINCT image FROM scans WHERE scanned_at >= ? ORDER BY image", (since_s,))]
        for image in images:
            last = self.db.execute(
                "SELECT scanned_at, passed, counts FROM scans WHERE image=? ORDER BY id DESC LIMIT 1", (image,)
            ).fetchone()
            scans = self.db.execute(
                "SELECT COUNT(*) FROM scans WHERE image=? AND scanned_at >= ?", (image, since_s)).fetchone()[0]
            new = self.db.execute(
                "SELECT COUNT(*) FROM findings WHERE image=? AND first_seen >= ?", (image, since_s)).fetchone()[0]
            resolved = self.db.execute(
                "SELECT COUNT(*) FROM findings WHERE image=? AND resolved_at >= ?", (image, since_s)).fetchone()[0]
            pending = self.db.execute(
                "SELECT COUNT(*) FROM findings WHERE image=? AND resolved_at IS NULL", (image,)).fetchone()[0]
            out.append({
                "image": image, "scans": scans, "last_scan": last[0], "passed": bool(last[1]),
                "counts": json.loads(last[2]), "new": new, "resolved": resolved, "pending": pending,
            })
        return out
