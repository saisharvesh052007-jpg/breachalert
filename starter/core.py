"""Offline student scaffold. No networking or service startup."""
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
def load_fixture(relative_path):
    path = (ROOT / relative_path).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("Path outside project")
    text = path.read_text(encoding="utf-8")
    return json.loads(text) if path.suffix == ".json" else text

def process_record(record):
    """Implement project-specific validation and transformation."""
    raise NotImplementedError("See CONTRACT.md and ACCEPTANCE.md")
