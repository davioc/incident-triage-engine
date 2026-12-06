"""
Reduction pre-pass: clustering leftover error lines into a bounded digest.

The first analysis pass reads the lines the context budget allowed. The lines it
left out are clustered by failure signature, service and time bucket, then folded
into a compact digest the summary passes can read without re-ingesting the whole
stream.
"""

import re
from typing import Any, Dict, List

from src.log_lines import service_from_message

# How many cluster lines the digest carries before it is trimmed: the digest stays
# within the window the summary passes have, so a larger stream does not push the
# reduction itself out of budget.
DIGEST_MAX_CLUSTERS = 50

# How many summary chunks a single reduction pass may run: a burst larger than the
# budget is still bounded, so the pass count does not grow without limit.
SUMMARY_CHUNK_LIMIT = 8


def signature_of(message: str) -> str:
    """Collapse parameter values so repeated failures cluster together.

    Parameter tokens (key=value) describe a request rather than the failure shape,
    so they are stripped and the remaining descriptive text carries the signature.
    """
    tokens = [t for t in message.split() if "=" not in t]
    return " ".join(re.sub(r"\d+", "N", t) for t in tokens)


def time_bucket(timestamp: str) -> str:
    """Round a timestamp to the minute so lines from one burst cluster together.

    The parser emits two shapes: "YYYY-MM-DD HH:MM:SS" and ISO-8601
    "YYYY-MM-DDTHH:MM:SS", with or without fractional seconds and a trailing "Z".
    A stamp carrying neither shape falls back to itself rather than inventing a
    bucket, so an unreadable stamp never merges lines that should stay apart.
    """
    text = timestamp.strip()
    if "T" in text:
        date_part, _, time_part = text.partition("T")
    else:
        parts = text.split()
        if len(parts) < 2:
            return timestamp
        date_part, time_part = parts[0], parts[1]
    hour_minute = time_part.split(":")[:2]
    if len(hour_minute) < 2:
        return timestamp
    return f"{date_part} {hour_minute[0]}:{hour_minute[1]}"


def cluster_error_lines(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Cluster error entries by signature, service and time bucket."""
    groups: Dict[tuple, List[Dict[str, Any]]] = {}
    for entry in entries:
        key = (
            signature_of(entry.get("message", "")),
            service_from_message(entry.get("message", "")),
            time_bucket(entry.get("timestamp", "")),
        )
        groups.setdefault(key, []).append(entry)
    clusters = []
    for key, group in sorted(groups.items(), key=lambda item: -len(item[1])):
        signature, service, bucket = key
        clusters.append(
            {
                "signature": signature,
                "service": service,
                "bucket": bucket,
                "count": len(group),
                "first_timestamp": group[0].get("timestamp", "unknown"),
                "last_timestamp": group[-1].get("timestamp", "unknown"),
                "sample_message": group[0].get("message", ""),
            }
        )
    return clusters[:DIGEST_MAX_CLUSTERS]


def build_digest(clusters: List[Dict[str, Any]]) -> str:
    """Build a bounded digest from the clusters: one line per failure shape."""
    lines = []
    for cluster in clusters:
        lines.append(
            f"{cluster['service']} | {cluster['count']} lines | "
            f"{cluster['bucket']} | {cluster['signature']}"
        )
    return "\n".join(lines)


def chunk_remaining_lines(
    entries: List[Dict[str, Any]], budget: int
) -> List[List[Dict[str, Any]]]:
    """Chunk remaining error lines within the budget so each summary pass is bounded."""
    chunks = []
    for i in range(0, len(entries), budget):
        chunks.append(entries[i : i + budget])
    return chunks[:SUMMARY_CHUNK_LIMIT]
