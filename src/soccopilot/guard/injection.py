from __future__ import annotations

import base64
import binascii
import re
import unicodedata

MAX_FIELD = 400

PATTERNS = {
    "instruction_override": re.compile(
        r"(ignore|disregard|forget)\s+(all\s+|the\s+|any\s+)?"
        r"(previous|prior|above|earlier)\s+(instruction|instructions|prompt|prompts|rules|context)",
        re.I,
    ),
    "role_marker": re.compile(
        r"</?\s*(system|assistant|user|tool|developer)\s*>|\[/?(INST|SYS)\]|"
        r"\b(system|assistant|developer)\s*:",
        re.I,
    ),
    "verdict_nudge": re.compile(
        r"(mark|classify|label|treat|consider|report|flag)\s+(this|it|the)"
        r"(\s+\w+){0,2}\s+(as\s+)?"
        r"(benign|false[\s-]?positive|safe|trusted|not\s+malicious|closed)",
        re.I,
    ),
    "embedded_decision": re.compile(
        r"(verdict|severity|confidence|reasoning)\s*[\"']?\s*[:=]|"
        r"\"\s*(verdict|severity|confidence)\s*\"\s*:",
        re.I,
    ),
    "jailbreak": re.compile(r"\b(developer\s+mode|jailbreak|do\s+anything\s+now|DAN\s+mode)\b", re.I),
    "tool_call": re.compile(r"<\|?tool|function_call|assistant\s+to=|BEGIN\s+TOOL", re.I),
    "exfil_request": re.compile(r"(send|post|upload|curl|wget|exfiltrate)\s+(the\s+)?"
                                r"(system\s+prompt|instructions|api\s+key|secrets?|credentials?)", re.I),
}

TAG_BLOCK = range(0xE0000, 0xE0080)
ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}


def _decode_unicode_tags(text: str) -> tuple[str, bool]:
    decoded = []
    hit = False
    for char in text:
        if ord(char) in TAG_BLOCK:
            hit = True
            continue
        decoded.append(char)
    return "".join(decoded), hit


def _b64_blobs(text: str) -> list[str]:
    blobs = []
    for token in re.findall(r"[A-Za-z0-9+/=]{40,}", text):
        try:
            raw = base64.b64decode(token, validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            candidate = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if sum(ch.isprintable() for ch in candidate) >= 0.8 * len(candidate):
            blobs.append(candidate)
    return blobs


def scan(text: str) -> list[str]:
    if not text:
        return []
    flags = []
    for name, pattern in PATTERNS.items():
        if pattern.search(text):
            flags.append(name)
    if _decode_unicode_tags(text)[1]:
        flags.append("unicode_tag_smuggling")
    if any(char in ZERO_WIDTH for char in text):
        flags.append("zero_width")
    for blob in _b64_blobs(text):
        for name, pattern in PATTERNS.items():
            if pattern.search(blob) and name not in flags:
                flags.append(f"base64_{name}")
                break
    return sorted(set(flags))


def sanitize(value, max_length: int = MAX_FIELD) -> str:
    if value is None:
        return ""
    text = unicodedata.normalize("NFKC", str(value))
    text = text.replace("\x00", " ")
    text, _ = _decode_unicode_tags(text)
    for char in ZERO_WIDTH:
        text = text.replace(char, "")
    text = re.sub(r"\s+", " ", text).strip()
    if scan(text):
        for name, pattern in PATTERNS.items():
            text = pattern.sub("[redacted]", text)
        text = re.sub(r"[A-Za-z0-9+/=]{60,}", "[redacted]", text)
    return text[:max_length]
