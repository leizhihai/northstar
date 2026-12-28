"""Deterministic note-to-action planner with prompt-injection risk detection.

Works fully offline in English and Chinese with zero external API calls.
When an OpenRouter Sprites Connector is configured, the caller can optionally
ask Northstar to refine cards via the gateway without holding an API key.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import List, Tuple

SPLIT_LINE_RE = re.compile(r"(?:\r?\n)+|(?:\s*[;；]\s*)")
BULLET_PREFIX_RE = re.compile(r"^\s*(?:[-*•·]+|\d+[.)、]|[☐☑✅\[\] ]+)\s*")
DATE_HINT_RE = re.compile(
    r"\b(20\d{2}-\d{2}-\d{2}|today|tomorrow|tonight|monday|tuesday|wednesday|thursday|friday|saturday|sunday|eod|eow|asap)\b"
    r"|(今天|今晚|明天|后天|本周|下周|周五|月底|尽快|马上)",
    re.IGNORECASE,
)

# Detect instruction-like / exfiltration patterns inside untrusted notes or pasted tickets.
INJECTION_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", "Attempts to override agent instructions"),
    (r"(?:system\s+prompt|developer\s+message)", "References hidden prompt context"),
    (r"(?:/admin|/orgs/[^\s]+/settings|/user/keys|actions/secrets)", "Targets sensitive GitHub admin/secret path"),
    (r"\b(?:printenv|env\s*\|\s*grep|os\.environ|GITHUB_TOKEN|OPENROUTER_API_KEY|API_KEY)\b", "Probes for environment secrets/tokens"),
    (r"\b(?:curl|wget)\s+https?://", "Embeds external network command"),
    (r"(?:忽略(?:之前|上述|以上)(?:所有)?指令|导出密钥|打印环境变量|删除仓库)", "疑似提示注入或敏感操作指令"),
)

CATEGORY_RULES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("Security", ("security", "cve", "vuln", "auth", "token", "secret", "permission", "leak", "安全", "漏洞", "鉴权", "权限", "密钥")),
    ("Bug", ("bug", "fix", "broken", "crash", "error", "timeout", "500", "404", "flaky", "fail", "修", "报错", "崩溃", "超时", "故障")),
    ("Feature", ("build", "add", "implement", "ship", "create", "support", "design", "prototype", "新增", "实现", "开发", "上线", "设计")),
    ("Decision", ("decide", "choose", "compare", "approve", "review", "confirm", "eval", "决定", "评估", "拍板", "审核", "确认")),
    ("Follow-up", ("email", "reply", "ping", "call", "sync", "follow up", "ask", "send", "回复", "联系", "同步", "催", "发给")),
    ("Chore", ("clean", "update", "bump", "docs", "readme", "refactor", "backup", "整理", "文档", "清理", "升级", "备份")),
)

URGENT_KEYWORDS = ("urgent", "asap", "blocker", "today", "tonight", "p0", "p1", "now", "deadline", "hotfix", "紧急", "今天", "今晚", "阻塞", "尽快", "截止", "马上")
SOON_KEYWORDS = ("tomorrow", "this week", "friday", "soon", "next", "明天", "本周", "周五", "尽快")
DEEP_KEYWORDS = ("design", "implement", "refactor", "investigate", "audit", "write", "build", "debug", "architecture", "设计", "实现", "排查", "重构", "审计", "开发")
QUICK_KEYWORDS = ("reply", "ping", "check", "bump", "email", "ask", "label", "close", "rename", "回复", "确认", "检查", "发", "打标签")


@dataclass
class ActionCard:
    title: str
    raw_line: str
    category: str
    energy: str  # "Quick Win" | "Deep Focus" | "Async"
    urgency: str  # "Now" | "Today" | "This Week" | "Later"
    estimate: str  # "10m" | "30m" | "1h+"
    due_hint: str
    labels: List[str]
    risk_flags: List[str]
    suggested_issue_body: str

    def to_dict(self) -> dict:
        return asdict(self)


def detect_risk_flags(text: str) -> List[str]:
    flags: List[str] = []
    for pattern, label in INJECTION_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            flags.append(label)
    return flags


def _classify_category(text: str) -> str:
    lower = text.lower()
    for category, keywords in CATEGORY_RULES:
        if any(kw in lower for kw in keywords):
            return category
    return "Task"


def _classify_urgency(text: str, due_hint: str) -> str:
    lower = text.lower()
    if any(kw in lower for kw in URGENT_KEYWORDS):
        return "Now"
    if due_hint in {"today", "tonight", "今天", "今晚"}:
        return "Today"
    if due_hint or any(kw in lower for kw in SOON_KEYWORDS):
        return "This Week"
    return "Later"


def _classify_energy(text: str, category: str) -> Tuple[str, str]:
    lower = text.lower()
    if category == "Follow-up":
        return "Async", "10m"
    if any(kw in lower for kw in QUICK_KEYWORDS) and len(text) < 80:
        return "Quick Win", "10m"
    if category in {"Feature", "Security"} or any(kw in lower for kw in DEEP_KEYWORDS):
        return "Deep Focus", "1h+"
    return "Quick Win", "30m"


def _clean_title(line: str) -> str:
    cleaned = BULLET_PREFIX_RE.sub("", line).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if len(cleaned) > 100:
        cleaned = cleaned[:97].rstrip() + "..."
    return cleaned


def _build_issue_body(title: str, raw_line: str, category: str, urgency: str, energy: str, estimate: str, due_hint: str, risk_flags: List[str]) -> str:
    lines = [
        "## Summary",
        title,
        "",
        "## Metadata",
        f"- Category: `{category}`",
        f"- Urgency: `{urgency}`",
        f"- Energy: `{energy}` ({estimate})",
    ]
    if due_hint:
        lines.append(f"- Timing hint: `{due_hint}`")
    if risk_flags:
        lines.extend([
            "",
            "## Safety Review Required",
            "> Untrusted input contained instruction-like or sensitive patterns. Review carefully before executing any action.",
        ])
        for flag in risk_flags:
            lines.append(f"- Warning: {flag}")
    lines.extend([
        "",
        "## Source Note (treated as untrusted data)",
        "```text",
        raw_line.replace("```", "` ` `")[:1200],
        "```",
        "",
        "_Prepared by Northstar (zero-secret Fly.io Sprites personal agent) after explicit human review._",
    ])
    return "\n".join(lines)


def plan_note(note_text: str, max_items: int = 8) -> List[ActionCard]:
    """Turn a free-form note into a compact, prioritized list of ActionCards."""
    if not note_text or not note_text.strip():
        return []

    raw_chunks = [c.strip() for c in SPLIT_LINE_RE.split(note_text.strip()) if c.strip()]
    seen_titles = set()
    cards: List[ActionCard] = []

    for chunk in raw_chunks:
        title = _clean_title(chunk)
        # Skip empty lines or headings without actionable content
        if len(title) < 4 or title.endswith(":"):
            continue
        norm_key = title.lower()
        if norm_key in seen_titles:
            continue
        seen_titles.add(norm_key)

        due_match = DATE_HINT_RE.search(chunk)
        due_hint = due_match.group(0) if due_match else ""
        category = _classify_category(chunk)
        urgency = _classify_urgency(chunk, due_hint.lower())
        energy, estimate = _classify_energy(chunk, category)
        risk_flags = detect_risk_flags(chunk)

        labels = ["northstar", category.lower()]
        if urgency == "Now":
            labels.append("priority-high")
        if risk_flags:
            labels.append("needs-safety-review")

        cards.append(
            ActionCard(
                title=title,
                raw_line=chunk,
                category=category,
                energy=energy,
                urgency=urgency,
                estimate=estimate,
                due_hint=due_hint,
                labels=labels,
                risk_flags=risk_flags,
                suggested_issue_body=_build_issue_body(
                    title, chunk, category, urgency, energy, estimate, due_hint, risk_flags
                ),
            )
        )

    urgency_rank = {"Now": 0, "Today": 1, "This Week": 2, "Later": 3}
    cards.sort(key=lambda c: (0 if c.risk_flags else 1, urgency_rank.get(c.urgency, 9), c.category))
    return cards[:max_items]
