"""Timezone, UTC conversion, and DST-safe deadline utilities."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    """Return current UTC datetime formatted as ISO-8601 Z string."""
    return to_utc_iso(utc_now())


def parse_iso_utc(value: str) -> datetime:
    """Parse an ISO-8601 timestamp string and normalize to UTC."""
    if not value:
        raise ValueError("Empty timestamp")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_utc_iso(dt: datetime) -> str:
    """Serialize a datetime to canonical ISO-8601 UTC string ending in Z."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def get_zoneinfo(tz_name: str) -> ZoneInfo:
    """Resolve an IANA timezone name, raising ValueError if invalid."""
    try:
        return ZoneInfo(tz_name or "UTC")
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"Unknown timezone: {tz_name}") from exc


def format_dual_timezone(utc_dt_or_str: datetime | str | None, store_tz: str) -> dict:
    """Format a timestamp in both store timezone and UTC with DST metadata."""
    if utc_dt_or_str is None:
        return {
            "utc_iso": None,
            "utc_display": "N/A",
            "store_tz": store_tz or "UTC",
            "store_iso": None,
            "store_display": "N/A",
            "is_dst": False,
            "utc_offset": "+00:00",
        }
    dt_utc = parse_iso_utc(utc_dt_or_str) if isinstance(utc_dt_or_str, str) else utc_dt_or_str.astimezone(timezone.utc)
    zi = get_zoneinfo(store_tz or "UTC")
    local_dt = dt_utc.astimezone(zi)
    dst_delta = local_dt.dst()
    is_dst = bool(dst_delta and dst_delta != timedelta(0))
    offset = local_dt.strftime("%z")
    offset_fmt = f"{offset[:3]}:{offset[3:]}" if len(offset) == 5 else "+00:00"
    tz_abbr = local_dt.tzname() or store_tz
    return {
        "utc_iso": to_utc_iso(dt_utc),
        "utc_display": dt_utc.strftime("%Y-%m-%d %H:%M UTC"),
        "store_tz": store_tz or "UTC",
        "store_iso": local_dt.replace(microsecond=0).isoformat(),
        "store_display": f"{local_dt.strftime('%Y-%m-%d %H:%M')} {tz_abbr} (UTC{offset_fmt})",
        "is_dst": is_dst,
        "utc_offset": offset_fmt,
    }


def compute_deadline_countdown(due_at_utc: str | datetime, now_utc: datetime | None = None) -> dict:
    """Compute exact remaining hours/minutes until deadline."""
    now = now_utc or utc_now()
    due = parse_iso_utc(due_at_utc) if isinstance(due_at_utc, str) else due_at_utc.astimezone(timezone.utc)
    diff = due - now
    total_seconds = int(diff.total_seconds())
    overdue = total_seconds < 0
    abs_seconds = abs(total_seconds)
    days = abs_seconds // 86400
    hours = (abs_seconds % 86400) // 3600
    minutes = (abs_seconds % 3600) // 60
    if overdue:
        label = f"Overdue by {days}d {hours}h" if days else f"Overdue by {hours}h {minutes}m"
    elif days > 0:
        label = f"{days}d {hours}h remaining"
    else:
        label = f"{hours}h {minutes}m remaining"
    return {
        "overdue": overdue,
        "seconds_remaining": total_seconds,
        "hours_remaining": round(total_seconds / 3600.0, 2),
        "label": label,
    }


def shift_local_wall_days(utc_dt: datetime, store_tz: str, days: int) -> datetime:
    """Shift a UTC instant by calendar days in the store's local wall clock, handling DST."""
    zi = get_zoneinfo(store_tz)
    local_dt = utc_dt.astimezone(zi)
    target_naive = local_dt.replace(tzinfo=None) + timedelta(days=days)
    # Re-attach ZoneInfo preserving fold=0 (standard/earlier occurrence on ambiguous times)
    shifted_local = target_naive.replace(tzinfo=zi, fold=0)
    return shifted_local.astimezone(timezone.utc)


def parse_reminder_interval(interval_label: str) -> timedelta:
    """Parse reminder interval strings such as '168h', '72h', '24h', '7d', '3d'."""
    s = interval_label.strip().lower()
    if s.endswith("h") and s[:-1].isdigit():
        return timedelta(hours=int(s[:-1]))
    if s.endswith("d") and s[:-1].isdigit():
        return timedelta(days=int(s[:-1]))
    if s.endswith("m") and s[:-1].isdigit():
        return timedelta(minutes=int(s[:-1]))
    raise ValueError(f"Unsupported reminder interval: {interval_label}")


def compute_reminder_scheduled_utc(due_at_utc: str | datetime, interval_label: str, store_tz: str) -> datetime:
    """Compute exact UTC reminder fire time before due date.

    - Hour/minute intervals (e.g. '24h', '4h') subtract exact elapsed duration in UTC,
      ensuring DST spring-forward/fall-back transitions always fire at the true elapsed lead time.
    - Calendar day intervals (e.g. '7d', '3d') subtract calendar days in store local wall time
      across DST transitions and convert back to UTC.
    """
    due_dt = parse_iso_utc(due_at_utc) if isinstance(due_at_utc, str) else due_at_utc.astimezone(timezone.utc)
    s = interval_label.strip().lower()
    if s.endswith("d") and s[:-1].isdigit():
        return shift_local_wall_days(due_dt, store_tz, -int(s[:-1]))
    delta = parse_reminder_interval(s)
    return due_dt - delta
