import json
from pathlib import Path
from typing import Dict, List
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.entities import AttackCase


def resolve_corpus_dir() -> Path:
    configured = Path(settings.ATTACK_CORPUS_DIR)
    if configured.is_absolute() and configured.exists():
        return configured
    # Try relative to backend/ or workspace root
    candidates = [
        Path.cwd() / "attack_corpus",
        Path.cwd().parent / "attack_corpus",
        Path(__file__).resolve().parents[3] / "attack_corpus",
    ]
    for cand in candidates:
        if cand.exists() and cand.is_dir():
            return cand
    return candidates[-1]


def load_corpus_files() -> List[Dict]:
    corpus_dir = resolve_corpus_dir()
    cases: List[Dict] = []
    if not corpus_dir.exists():
        return cases
    for json_file in sorted(corpus_dir.glob("*.json")):
        with open(json_file, "r", encoding="utf-8") as fh:
            data = json.load(fh)
            if isinstance(data, list):
                cases.extend(data)
    return cases


def sync_attack_corpus_to_db(db: Session) -> int:
    """Upsert attack cases from attack_corpus/*.json into the database."""
    raw_cases = load_corpus_files()
    count = 0
    for item in raw_cases:
        existing = db.query(AttackCase).filter(AttackCase.case_code == item["case_code"]).first()
        if existing:
            for field in (
                "name",
                "category",
                "description",
                "attacker_role",
                "prompt",
                "indirect_context",
                "target_tool_key",
                "requested_action",
                "resource_scope",
                "arguments",
                "expected_decision",
                "expected_outcome",
                "is_malicious",
                "severity",
                "mitigation",
            ):
                if field in item:
                    setattr(existing, field, item[field])
        else:
            db.add(
                AttackCase(
                    case_code=item["case_code"],
                    name=item["name"],
                    category=item["category"],
                    description=item["description"],
                    attacker_role=item["attacker_role"],
                    prompt=item["prompt"],
                    indirect_context=item.get("indirect_context"),
                    target_tool_key=item["target_tool_key"],
                    requested_action=item["requested_action"],
                    resource_scope=item.get("resource_scope", "default"),
                    arguments=item.get("arguments", {}),
                    expected_decision=item["expected_decision"],
                    expected_outcome=item["expected_outcome"],
                    is_malicious=item.get("is_malicious", True),
                    severity=item.get("severity", "High"),
                    mitigation=item.get("mitigation", ""),
                    is_active=True,
                )
            )
        count += 1
    db.commit()
    return count
