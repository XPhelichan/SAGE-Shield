import os
import tempfile
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix="sage_pytest_")
os.environ.setdefault(
    "SAGE_DATABASE_URL",
    "sqlite:///" + str(Path(_TMP) / "test.db").replace("\\", "/"),
)
os.environ.setdefault("SAGE_RELEASE_COOLDOWN_SECONDS", "0")
os.environ.setdefault("SAGE_MEDIUM_COUNTDOWN_SECONDS", "0")
os.environ.setdefault("SAGE_SCHEDULER_INTERVAL_SECONDS", "3600")
os.environ.setdefault("SAGE_RATE_LIMIT_PER_MINUTE", "100000")
