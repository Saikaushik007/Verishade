"""Build timelines only from provider/source dates that were actually supplied."""

from datetime import datetime, timezone


def analyze_temporal_context(sources: list[dict], investigation_at: str) -> dict:
    timeline = [{"kind": "investigation_retrieval", "date": investigation_at,
                 "label": "VeriShade retrieved provider results", "source_url": None}]
    published = []
    for source in sources:
        if source.get("published_at"):
            item = {"kind": "source_publication", "date": source["published_at"],
                    "label": source.get("title") or source.get("domain") or "Discovered source",
                    "source_url": source.get("page_url"), "date_origin": "provider/source metadata"}
            timeline.append(item)
            published.append(item)
        if source.get("modified_at"):
            timeline.append({"kind": "source_modification", "date": source["modified_at"],
                             "label": source.get("title") or source.get("domain") or "Discovered source",
                             "source_url": source.get("page_url"), "date_origin": "provider/source metadata"})

    def sort_key(item):
        value = item.get("date")
        if not value:
            return (1, "")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return (0, parsed.astimezone(timezone.utc).isoformat())
        except (ValueError, TypeError):
            return (1, str(value))

    timeline.sort(key=sort_key)
    earliest = min(published, key=sort_key) if published else None
    return {
        "timeline": timeline,
        "earliest_discovered_appearance": earliest,
        "publication_date_count": len(published),
        "limitations": ["The earliest dated page in these returned results is only the earliest discovered appearance among available search results.",
                        "A source publication or modification date does not establish the image's creation date or first publication."]
        if published else ["No source publication or modification dates were supplied by the provider; their dates remain unknown.",
                           "The system retrieval timestamp is not a publication or image creation date."],
    }
