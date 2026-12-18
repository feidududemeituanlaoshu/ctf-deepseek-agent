"""Thread-safe episodic experience memory for cross-challenge learning within a benchmark run."""

from __future__ import annotations

import json
import math
import os
import re
import threading
from dataclasses import dataclass, asdict
from pathlib import Path


_FLAG_RE = re.compile(r"(?:[a-z0-9_-]{0,12})?(?:flag|ctf)\{[^\r\n\s\}]{2,120}\}", re.IGNORECASE)
_IP_PORT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")

# Weighted technical domain tags: high-signal vuln/protocol tags (3), frameworks/DBs (2), generic terms (1)
_GENERIC_TAGS = {
    "go", "format", "session", "hash", "cookie", "git", "sql", "ssh", "ftp", "dns",
    "zip", "tar", "pdf", "png", "jpg", "base64", "nginx", "apache", "php", "java",
    "rust", "ruby", "perl", "cgi", "node", "nodejs", "react", "vue", "xor", "md5", "sha1",
}
_FRAMEWORK_TAGS = {
    "flask", "werkzeug", "django", "fastapi", "uvicorn", "express", "nextjs", "laravel",
    "wordpress", "caddy", "tomcat", "spring", "jsp", "golang", "rails", "sqlite", "mysql",
    "mariadb", "postgres", "postgresql", "mongodb", "redis", "memcached", "gitea", "gitlab",
    "jenkins", "docker", "kubernetes", "k8s", "oauth", "saml", "csrf", "cors", "xss",
    "smb", "ldap", "smtp", "websocket", "mqtt", "snmp", "pcap", "wireshark", "stego", "exif", "binwalk",
    "elf", "pwn", "gdb", "rsa", "aes", "ecc", "sudo", "suid", "cron",
}
_HIGH_SIGNAL_TAGS = {
    "jinja", "jinja2", "ssti", "prototype", "graphql", "sqli", "jwt", "xxe", "ssrf",
    "lfi", "rfi", "rce", "upload", "symlink", "traversal", "deserialization", "pickle",
    "yaml", "phar", "fastjson", "log4j", "grpc", "protobuf", "cap_", "rop", "ret2libc",
    "heap", "uaf", "bof", "canary", "pie", "shellcode", "ecb", "cbc", "gcm", "ecdsa",
    "lcg", "prng", "padding",
}
_TECH_KEYWORDS = _GENERIC_TAGS | _FRAMEWORK_TAGS | _HIGH_SIGNAL_TAGS


def tag_weight(tag: str) -> int:
    if tag in _HIGH_SIGNAL_TAGS:
        return 3
    if tag in _FRAMEWORK_TAGS:
        return 2
    return 1


def _is_trivial_cmd(cmd: str) -> bool:
    low = (cmd or "").strip().lower()
    return (
        len(low) < 12
        or low.startswith(("ls", "pwd", "id", "whoami", "echo ", "cat flag", "cat /flag"))
    )


def _sanitize(text: str, max_len: int = 180) -> str:
    """Strip flags and target-specific IPs so memories generalize cleanly without leakage."""
    s = _FLAG_RE.sub("<REDACTED_FLAG>", text or "")
    s = _IP_PORT_RE.sub("<TARGET>", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len]


_CATEGORY_KEYWORDS = {
    "web": {"flask", "werkzeug", "django", "fastapi", "express", "nextjs", "laravel", "wordpress", "php", "nginx", "apache", "jinja", "jinja2", "ssti", "sqli", "xss", "csrf", "cors", "jwt", "xxe", "ssrf", "lfi", "rfi", "graphql", "prototype", "cookie", "session", "oauth", "saml", "upload", "traversal"},
    "binary": {"elf", "pwn", "gdb", "rop", "ret2libc", "heap", "uaf", "bof", "canary", "pie", "shellcode"},
    "crypto": {"rsa", "aes", "ecc", "ecb", "cbc", "gcm", "ecdsa", "lcg", "prng", "padding", "xor", "md5", "sha1", "hash"},
    "cloud": {"docker", "kubernetes", "k8s", "cap_", "sudo", "suid", "cron", "gitea", "gitlab", "jenkins"},
    "network": {"smb", "ldap", "smtp", "ssh", "ftp", "dns", "pcap", "wireshark", "snmp", "mqtt", "grpc", "redis", "mongodb", "postgres", "postgresql", "mysql", "mariadb"},
}


def infer_category(tags: set[str]) -> str:
    best_cat = "general"
    best_hits = 0
    for cat, kw in _CATEGORY_KEYWORDS.items():
        hits = len(tags & kw)
        if hits > best_hits:
            best_hits = hits
            best_cat = cat
    return best_cat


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
    category: str = "general"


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
                    raw_tags = list(item.get("tags") or [])[:12]
                    self._entries.append(
                        MemoryEntry(
                            unique_code=str(item.get("unique_code", "seed")),
                            solved=bool(item.get("solved", False)),
                            exit_reason=str(item.get("exit_reason", "unknown")),
                            tags=raw_tags,
                            notes=list(item.get("notes") or [])[:4],
                            key_actions=list(item.get("key_actions") or [])[:4],
                            category=str(item.get("category") or infer_category(set(raw_tags))),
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
        # For solved tasks: pick highest-novelty / decisive mid-to-late non-trivial commands (not just tail cat/submit)
        # For failed tasks: pick mid-to-late dead-end commands (not just early generic recon)
        if solved:
            ranked = []
            for idx, rec in enumerate(cmd_history or []):
                cmd = (getattr(rec, "norm_cmd", "") or "").strip()
                if not cmd or _is_trivial_cmd(cmd):
                    continue
                nov = float(getattr(rec, "novelty", 0.5) or 0.5)
                # Prefer middle/late high-novelty turning-point commands
                pos_bonus = 0.25 if idx >= max(1, len(cmd_history) // 3) else 0.0
                ranked.append((nov + pos_bonus, _sanitize(cmd, 110)))
            ranked.sort(key=lambda x: x[0], reverse=True)
            seen_win: list[str] = []
            for _, sc in ranked:
                if sc and sc not in seen_win:
                    seen_win.append(sc)
                if len(seen_win) >= 3:
                    break
            key_actions = seen_win or [_sanitize(c, 110) for c in raw_cmds[-3:] if c.strip()]
        else:
            start_idx = len(raw_cmds) // 3 if len(raw_cmds) >= 6 else 0
            seen_fail: list[str] = []
            for c in raw_cmds[start_idx:]:
                if _is_trivial_cmd(c):
                    continue
                sc = _sanitize(c, 100)
                if sc and sc not in seen_fail:
                    seen_fail.append(sc)
                if len(seen_fail) >= 4:
                    break
            key_actions = seen_fail or [_sanitize(c, 100) for c in raw_cmds[-3:] if c.strip()]

        entry = MemoryEntry(
            unique_code=unique_code,
            solved=solved,
            exit_reason=exit_reason,
            tags=tags[:12],
            notes=sanitized_notes,
            key_actions=key_actions,
            category=infer_category(set(tags)),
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
        min_score: int = 4,
        max_chars: int = 480,
    ) -> str:
        """Retrieve up to 1 win-pattern and 1 pitfall-lesson using weighted tech-tag overlap."""
        q_tags = extract_tech_tags(query_text)
        if not q_tags:
            return ""

        with self._lock:
            snapshot = list(self._entries)

        if not snapshot:
            return ""

        q_cat = infer_category(q_tags)
        # Compute lightweight BM25-style IDF over corpus tags so rare vuln tags outrank common ones
        n_docs = len(snapshot)
        df: dict[str, int] = {}
        for entry in snapshot:
            for t in set(entry.tags):
                df[t] = df.get(t, 0) + 1

        wins: list[tuple[float, MemoryEntry]] = []
        lessons: list[tuple[float, MemoryEntry]] = []
        for entry in snapshot:
            if exclude_code and entry.unique_code == exclude_code:
                continue
            e_tags = set(entry.tags)
            shared = q_tags & e_tags
            if len(shared) < min_overlap:
                continue
            # Category mismatch guard: if both query and entry have strong distinct domains, require higher overlap
            e_cat = entry.category or infer_category(e_tags)
            if q_cat != "general" and e_cat != "general" and q_cat != e_cat and len(shared) < (min_overlap + 1):
                continue
            weighted = sum(tag_weight(t) for t in shared)
            if weighted < min_score:
                continue
            idf_score = sum(
                tag_weight(t) * math.log(1.0 + (n_docs - df.get(t, 0) + 0.5) / (df.get(t, 0) + 0.5))
                for t in shared
            )
            cat_bonus = 1.2 if (q_cat != "general" and q_cat == e_cat) else 0.0
            live_bonus = 0.0 if entry.unique_code.startswith("seed_") else 0.8
            rank_score = idf_score + cat_bonus + live_bonus
            if entry.solved:
                wins.append((rank_score, entry))
            else:
                lessons.append((rank_score, entry))

        wins.sort(key=lambda x: x[0], reverse=True)
        lessons.sort(key=lambda x: x[0], reverse=True)

        blocks: list[str] = []
        if wins:
            _, w = wins[0]
            common = ", ".join(sorted(q_tags & set(w.tags), key=tag_weight, reverse=True)[:5])
            detail = "; ".join(w.notes[:2]) if w.notes else " | ".join(w.key_actions[:2])
            if detail:
                blocks.append(f"[SESSION WIN PATTERN ({common})]: {detail[:210]}")
        if lessons:
            _, f = lessons[0]
            common = ", ".join(sorted(q_tags & set(f.tags), key=tag_weight, reverse=True)[:5])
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
                tmp_path = path.with_suffix(".json.tmp")
                tmp_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
                os.replace(tmp_path, path)
            except Exception:
                pass
