"""Serialize local publication and preserve previous files until both copies succeed."""

from contextlib import contextmanager
import os
from threading import RLock

PUBLICATION_LOCK = RLock()
PENDING = ".sentinelgate-publication-pending"


@contextmanager
def publication(destination, mirror, revision):
    from reporting.assessment_report import check_report_path, _publish
    from reporting.integrity_manifest import MANIFEST_NAME

    with PUBLICATION_LOCK:
        targets = {destination.absolute(), mirror.absolute()}
        current = {mirror.parent / "errors-and-blocks.json"}
        if (destination.parent / "supervisor-session.json").is_file() and mirror.parent != destination.parent.absolute():
            current.add(mirror.parent / "supervisor-session.json")
        immutable = set()
        for path in targets:
            check_report_path(path)
            path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            if (path.parent / MANIFEST_NAME).exists():
                raise ValueError("Cannot publish to a sealed archive")
            current.update((path, path.with_suffix(".html")))
            history = path.parent / (path.stem + "_history")
            for ext in (".html", ".json"):
                immutable.add(history / (path.stem + "-" + revision + ext))
        for path in current | immutable:
            check_report_path(path)
        if any(path.exists() for path in immutable):
            raise FileExistsError("Revision already exists")
        marker = destination.parent / PENDING
        backups = {}
        created = set()
        _publish(marker, revision, immutable=True)
        try:
            for path in current:
                if path.exists():
                    backup = path.with_name("." + path.name + "." + revision + ".bak")
                    os.link(path, backup)
                    backups[path] = backup
                else:
                    created.add(path)
            yield
        except BaseException:
            for path in created | immutable:
                path.unlink(missing_ok=True)
            for path, backup in backups.items():
                if not path.exists() or not os.path.samefile(path, backup):
                    os.replace(backup, path)
            marker.unlink()
            raise
        else:
            marker.unlink()
        finally:
            if not marker.exists():
                for backup in backups.values():
                    backup.unlink(missing_ok=True)
