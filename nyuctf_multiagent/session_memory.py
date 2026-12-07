"""Thread-safe episodic experience memory for cross-challenge learning within a benchmark run."""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, asdict
from pathlib import Path


_FLAG_RE = re.compile(r"(?:[a-z0-9_-]{0,12})?(?:flag|ctf)\{[^\r\n\s\}]{2,120}\}", re.IGNORECASE)
_IP_PORT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")

# Curated high-signal technical tags for cross-challenge matching (avoid generic English stopwords)
_TECH_KEYWORDS = {
    "flask", "jinja", "jinja2", "ssti", "werkzeug", "django", "fastapi", "uvicorn",
    "express", "node", "nodejs", "nextjs", "react", "vue", "prototype", "graphql",
    "php", "laravel", "wordpress", "apache", "nginx", "caddy", "tomcat", "spring", "java", "jsp",
    "golang", "go", "rust", "ruby", "rails", "perl", "cgi",
    "sql", "sqli", "sqlite", "mysql", "mariadb", "postgres", "postgresql", "mongodb", "redis", "memcached",
    "jwt", "oauth", "saml", "cookie", "session", "csrf", "cors", "xss", "xxe", "ssrf", "lfi", "rfi", "rce",
    "upload", "symlink", "traversal", "deserialization", "pickle", "yaml", "phar", "fastjson", "log4j",
    "ssh", "ftp", "smb", "ldap", "dns", "smtp", "grpc", "websocket", "protobuf", "mqtt", "snmp",
    "git", "gitea", "gitlab", "jenkins", "docker", "kubernetes", "k8s", "sudo", "suid", "cron", "cap_",
    "elf", "pwn", "rop", "ret2libc", "heap", "uaf", "bof", "format", "canary", "pie", "gdb", "shellcode",
    "rsa", "aes", "ecb", "cbc", "gcm", "ecc", "ecdsa", "lcg", "prng", "xor", "hash", "md5", "sha1", "padding",
    "pcap", "wireshark", "png", "jpg", "zip", "pdf", "tar", "base64", "stego", "exif", "binwalk",
}


def _sanitize(text: str, max_len: int = 180) -> str:
    """Strip flags and target-specific IPs so memories generalize cleanly without leakage."""
    s = _FLAG_RE.sub("<REDACTED_FLAG>", text or "")
    s = _IP_PORT_RE.sub("<TARGET>", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len]


def extract_tech_tags(text: str) -> set[str]:
    """Extract normalized technical domain keywords from text."""
    tokens = set(re.findall(r"[a-z0-9_]{2,24}", (text or "").lower()))
    return tokens & _TECH_KEYWORDS


@dataclass
class MemoryEntry:
    unique_code: str
    solved: bool
    exit_reason: str
    tags: list[str]
    notes: list[str]
    key_actions: list[str]


class SessionMemory:
    """In-run + pre-seeded episodic memory storing sanitized win patterns and dead-end lessons."""

    def __init__(self, max_entries: int = 120, load_seed: bool = True, seed_path: Path | None = None):
        self._lock = threading.Lock()
        self._entries: list[MemoryEntry] = []
        self._max_entries = max_entries
        if load_seed:
            path = seed_path or (Path(__file__).resolve().parents[1] / "knowledge" / "seed_memory.json")
            self.load(path)

    def load(self, path: Path) -> int:
        """Load pre-distilled sanitized seed memories if available."""
        if not path or not path.exists():
            return 0
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return 0
        if not isinstance(raw, list):
            return 0
        loaded = 0
        with self._lock:
            for item in raw:
                if not isinstance(item, dict):
                    continue
                try:
                    self._entries.append(
                        MemoryEntry(
                            unique_code=str(item.get("unique_code", "seed")),
                            solved=bool(item.get("solved", False)),
                            exit_reason=str(item.get("exit_reason", "unknown")),
                            tags=list(item.get("tags") or [])[:12],
                            notes=list(item.get("notes") or [])[:4],
                            key_actions=list(item.get("key_actions") or [])[:4],
                        )
                    )
                    loaded += 1
                except Exception:
                    continue
            if len(self._entries) > self._max_entries:
                self._entries = self._entries[-self._max_entries :]
        return loaded

    def record_outcome(
        self,
        unique_code: str,
        solved: bool,
        exit_reason: str,
        description: str,
        notes: list[str],
        cmd_history: list,
    ) -> None:
        """Record a completed or stuck/failed challenge as a sanitized reusable memory card."""
        raw_cmds = [getattr(r, "norm_cmd", "") or "" for r in (cmd_history or [])]
        blob = " ".join([description or "", " ".join(notes or []), " ".join(raw_cmds[-8:])])
        tags = sorted(extract_tech_tags(blob))
        if not tags and not notes:
            return

        sanitized_notes = [_sanitize(n, 140) for n in (notes or [])[:4] if (n or "").strip()]
        # For solved tasks keep the decisive tail commands; for failed tasks keep distinct tried approaches
        if solved:
            tail = [c for c in raw_cmds[-4:] if c.strip()]
            key_actions = [_sanitize(c, 110) for c in tail[-3:]]
        else:
            seen: list[str] = []
            for c in raw_cmds:
                sc = _sanitize(c, 100)
                if sc and sc not in seen:
                    seen.append(sc)
                if len(seen) >= 4:
                    break
            key_actions = seen

        entry = MemoryEntry(
            unique_code=unique_code,
            solved=solved,
            exit_reason=exit_reason,
            tags=tags[:12],
            notes=sanitized_notes,
            key_actions=key_actions,
        )
        with self._lock:
            # Replace prior entry for same challenge if re-run
            self._entries = [e for e in self._entries if e.unique_code != unique_code]
            self._entries.append(entry)
            if len(self._entries) > self._max_entries:
                self._entries = self._entries[-self._max_entries :]

    def retrieve(
        self,
        query_text: str,
        exclude_code: str = "",
        min_overlap: int = 2,
        max_chars: int = 480,
    ) -> str:
        """Retrieve up to 1 win-pattern and 1 pitfall-lesson matching the query's tech tags."""
        q_tags = extract_tech_tags(query_text)
        if not q_tags:
            return ""

        with self._lock:
            snapshot = list(self._entries)

        wins: list[tuple[int, MemoryEntry]] = []
        lessons: list[tuple[int, MemoryEntry]] = []
        for entry in snapshot:
            if exclude_code and entry.unique_code == exclude_code:
                continue
            overlap = len(q_tags & set(entry.tags))
            if overlap >= min_overlap:
                # Slightly prefer live in-run memories over pre-seeded entries on ties
                rank_score = overlap + (0 if entry.unique_code.startswith("seed_") else 1)
                if entry.solved:
                    wins.append((rank_score, entry))
                else:
                    lessons.append((rank_score, entry))

        wins.sort(key=lambda x: x[0], reverse=True)
        lessons.sort(key=lambda x: x[0], reverse=True)

        blocks: list[str] = []
        if wins:
            _, w = wins[0]
            common = ", ".join(sorted(q_tags & set(w.tags))[:5])
            detail = "; ".join(w.notes[:2]) if w.notes else " | ".join(w.key_actions[:2])
            if detail:
                blocks.append(f"[SESSION WIN PATTERN ({common})]: {detail[:210]}")
        if lessons:
            _, f = lessons[0]
            common = ", ".join(sorted(q_tags & set(f.tags))[:5])
            detail = "; ".join(f.notes[:1] + f.key_actions[:2])
            if detail:
                blocks.append(
                    f"[SESSION PITFALL ({common}, exited={f.exit_reason}) — avoid repeating]: {detail[:210]}"
                )

        if not blocks:
            return ""
        combined = "\n".join(blocks)
        return combined[:max_chars]

    def save(self, path: Path) -> None:
        with self._lock:
            data = [asdict(e) for e in self._entries]
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception:
            pass
