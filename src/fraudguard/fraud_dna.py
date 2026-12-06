"""Motor determinista de perfiles temporales Fraud DNA; no produce scores de fraude.

Los eventos evaluados se comparan con historia elegible en [as_of - ventana, as_of). La etiqueta
sintética vive en un archivo distinto y nunca se acepta en el contrato de eventos.
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

import numpy as np

from fraudguard.schemas import (
    FraudDnaAssessment,
    FraudDnaDistribution,
    FraudDnaEvent,
    FraudDnaNovelty,
    FraudDnaProfileState,
    FraudDnaRunOutput,
    FraudDnaSourceManifest,
    FraudDnaTimeBucket,
    FraudDnaWeekdayBucket,
    FraudDnaWindowProfile,
)

PROFILE_VERSION = "fraud-dna-profile-v1"
FEATURE_VERSION = "fraud-dna-features-v1"
WINDOWS_DAYS = (7, 30, 90, 180)
SYNTHETIC_ENTITY_RE = re.compile(r"^syn_ent_[a-f0-9]{24}$")
SYNTHETIC_OBJECT_RE = re.compile(r"^syn_(?:evt|card|device)_[a-f0-9]{24}$")
HMAC_ID_RE = re.compile(r"^[a-f0-9]{64}$")


@dataclass(frozen=True)
class FraudDnaConfig:
    min_observations: int = 20
    min_history_days: int = 30
    stale_after_days: int = 30
    window_min_observations: int = 5
    min_source_coverage_days: int = 120

    def __post_init__(self):
        if min(self.min_observations, self.min_history_days, self.stale_after_days,
               self.window_min_observations, self.min_source_coverage_days) < 1:
            raise ValueError("Fraud DNA technical limits must be positive")


@dataclass(frozen=True)
class QualityGate:
    eligible: bool
    reasons: tuple[str, ...]
    events_seen: int
    entities_seen: int
    coverage_days: float
    missing_values: dict[str, int]


def data_quality_gate(
    events: Iterable[FraudDnaEvent], manifest: FraudDnaSourceManifest,
    minimum_coverage_days: int = 120,
) -> QualityGate:
    """Reject incomplete/alert-selected history. No ID is considered safe from its format alone."""
    rows = list(events)
    reasons: list[str] = []
    if not manifest.event_stream_complete:
        reasons.append("source_not_declared_complete")
    if manifest.provenance == "alert_selected_demo" or manifest.selection_policy != "all_events":
        reasons.append("alert_selected_source_not_eligible")
    if manifest.identifier_namespace == "demo_legacy" or manifest.pseudonymization_version == "demo_legacy_v0":
        reasons.append("legacy_demo_identifier_namespace_not_eligible")
    if manifest.provenance not in {"synthetic_generator_v1", "approved_complete_stream"}:
        reasons.append("source_provenance_not_approved")
    if not manifest.ground_truth_separate:
        reasons.append("ground_truth_not_separate")
    if manifest.coverage_end_at <= manifest.coverage_start_at:
        reasons.append("invalid_manifest_coverage")

    coverage_days = max(0.0, (manifest.coverage_end_at - manifest.coverage_start_at).total_seconds() / 86400)
    if coverage_days < minimum_coverage_days:
        reasons.append("manifest_coverage_below_minimum")
    if len(rows) != manifest.declared_event_count:
        reasons.append("declared_event_count_mismatch")
    entities = {e.entity_id for e in rows}
    if len(entities) != manifest.declared_entity_count:
        reasons.append("declared_entity_count_mismatch")
    if not rows:
        reasons.append("empty_event_stream")
    else:
        times = [e.event_time for e in rows]
        if min(times) > manifest.coverage_start_at + timedelta(days=1):
            reasons.append("observed_start_does_not_support_manifest_coverage")
        if max(times) < manifest.coverage_end_at - timedelta(days=1):
            reasons.append("observed_end_does_not_support_manifest_coverage")

    seen: set[str] = set()
    entity_for_event: dict[str, str] = {}
    missing = {k: 0 for k in ("product", "card_id", "device_id", "region_id")}
    for event in rows:
        if event.event_id in seen:
            reasons.append("duplicate_event_id")
        seen.add(event.event_id)
        prior_entity = entity_for_event.setdefault(event.event_id, event.entity_id)
        if prior_entity != event.entity_id:
            reasons.append("event_identifier_entity_mapping_changed")
        if (event.source_id != manifest.source_id or event.source_version != manifest.source_version
                or event.identifier_namespace != manifest.identifier_namespace
                or event.pseudonymization_version != manifest.pseudonymization_version
                or event.key_version != manifest.key_version):
            reasons.append("event_manifest_provenance_mismatch")
        if event.event_time < manifest.coverage_start_at or event.event_time >= manifest.coverage_end_at:
            reasons.append("event_outside_declared_coverage")
        if not math.isfinite(event.amount) or event.amount < 0:
            reasons.append("invalid_amount")
        for name in missing:
            if getattr(event, name) is None:
                missing[name] += 1

        # The namespace and version are explicit metadata. Format checks are additional integrity
        # checks, never the basis for inferring that an identifier is pseudonymized.
        if manifest.identifier_namespace == "synthetic_fraud_dna":
            if (manifest.pseudonymization_version != "synthetic_sha256_v1"
                    or not SYNTHETIC_ENTITY_RE.fullmatch(event.entity_id)
                    or not SYNTHETIC_OBJECT_RE.fullmatch(event.event_id)):
                reasons.append("synthetic_identifier_namespace_invalid")
            for value in (event.card_id, event.device_id):
                if value is not None and not SYNTHETIC_OBJECT_RE.fullmatch(value):
                    reasons.append("synthetic_attribute_namespace_invalid")
        elif manifest.identifier_namespace == "fraudguard_customer":
            if manifest.pseudonymization_version != "hmac_sha256_v1" or not HMAC_ID_RE.fullmatch(event.entity_id):
                reasons.append("hmac_identifier_provenance_invalid")
            for value in (event.event_id, event.card_id, event.device_id):
                if value is not None and not HMAC_ID_RE.fullmatch(value):
                    reasons.append("hmac_attribute_provenance_invalid")

    return QualityGate(not reasons, tuple(dict.fromkeys(reasons)), len(rows), len(entities), coverage_days, missing)


def load_source(events_path: str | Path, manifest_path: str | Path) -> tuple[list[FraudDnaEvent], FraudDnaSourceManifest]:
    manifest = FraudDnaSourceManifest.model_validate_json(Path(manifest_path).read_text(encoding="utf-8"))
    events: list[FraudDnaEvent] = []
    with Path(events_path).open(newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            for field in ("product", "card_id", "device_id", "region_id"):
                if row.get(field) == "":
                    row[field] = None
            events.append(FraudDnaEvent.model_validate(row))
    return events, manifest


def unavailable_output(reason: str, *, events_seen: int = 0, entities_seen: int = 0,
                       missing_values: dict[str, int] | None = None,
                       source_id: str | None = None, source_version: str | None = None) -> FraudDnaRunOutput:
    return FraudDnaRunOutput(status="SOURCE_UNAVAILABLE", reason=reason[:256], source_id=source_id,
                             source_version=source_version, events_seen=events_seen,
                             entities_seen=entities_seen, missing_values=missing_values or {})


class FraudDnaEngine:
    def __init__(self, settings: FraudDnaConfig | None = None):
        self.settings = settings or FraudDnaConfig()

    def validate(self, events: Iterable[FraudDnaEvent], manifest: FraudDnaSourceManifest) -> QualityGate:
        return data_quality_gate(events, manifest, self.settings.min_source_coverage_days)

    def assess(
        self,
        events: Iterable[FraudDnaEvent],
        manifest: FraudDnaSourceManifest,
        targets: Iterable[FraudDnaEvent],
    ) -> FraudDnaRunOutput:
        history = list(events)
        targets = list(targets)
        gate = self.validate(history, manifest)
        if not gate.eligible:
            return unavailable_output(";".join(gate.reasons), events_seen=gate.events_seen,
                                     entities_seen=gate.entities_seen, missing_values=gate.missing_values,
                                     source_id=manifest.source_id, source_version=manifest.source_version)
        mismatched = [t for t in targets if not _target_matches_manifest(t, manifest)]
        if mismatched:
            return unavailable_output("target_identifier_or_provenance_mismatch", events_seen=gate.events_seen,
                                     entities_seen=gate.entities_seen, missing_values=gate.missing_values,
                                     source_id=manifest.source_id, source_version=manifest.source_version)
        assessments = [self.assess_event(history, target, manifest) for target in targets]
        return FraudDnaRunOutput(status="AVAILABLE", source_id=manifest.source_id,
                                 source_version=manifest.source_version, events_seen=gate.events_seen,
                                 entities_seen=gate.entities_seen, missing_values=gate.missing_values,
                                 assessments=assessments)

    def assess_event(
        self, events: Iterable[FraudDnaEvent], target: FraudDnaEvent, manifest: FraudDnaSourceManifest
    ) -> FraudDnaAssessment:
        """Assess one target with only same-entity events strictly earlier than event_time."""
        as_of = target.event_time
        prior = sorted((e for e in events if e.entity_id == target.entity_id and e.event_time < as_of),
                       key=lambda e: (e.event_time, e.event_id))
        state = _profile_state(prior, as_of, self.settings)
        windows = [self._window_profile(prior, target, manifest, days) for days in WINDOWS_DAYS]
        novelty = _novelty(prior, target, state, manifest, as_of, self.settings)
        fingerprint = "|".join((target.entity_id, target.event_id, as_of.isoformat(), manifest.source_version,
                                 PROFILE_VERSION, FEATURE_VERSION))
        snapshot_id = hashlib.sha256(fingerprint.encode()).hexdigest()[:32]
        return FraudDnaAssessment(
            snapshot_id=snapshot_id, entity_id=target.entity_id, event_id=target.event_id,
            event_time=target.event_time, as_of=as_of, profile_version=PROFILE_VERSION,
            feature_version=FEATURE_VERSION, source_id=manifest.source_id, source_version=manifest.source_version,
            identifier_namespace=manifest.identifier_namespace,
            pseudonymization_version=manifest.pseudonymization_version, key_version=manifest.key_version,
            profile_state=state, windows=windows, novelty=novelty,
        )

    def _window_profile(self, prior: list[FraudDnaEvent], target: FraudDnaEvent,
                        manifest: FraudDnaSourceManifest, days: int) -> FraudDnaWindowProfile:
        as_of = target.event_time
        start = as_of - timedelta(days=days)
        unavailable_reason = None
        if start < manifest.coverage_start_at or as_of > manifest.coverage_end_at:
            unavailable_reason = "source_coverage_insufficient"
        rows = [e for e in prior if start <= e.event_time < as_of]
        if unavailable_reason is None and len(rows) < self.settings.window_min_observations:
            unavailable_reason = "insufficient_observations"

        full_day_counts, same_time_counts = _frequency_samples(rows, start, as_of)
        target_day_start = as_of.replace(hour=0, minute=0, second=0, microsecond=0)
        elapsed_fraction = (as_of - target_day_start).total_seconds() / 86400
        current_day_count = sum(1 for event in rows if event.event_time.date() == as_of.date()) + 1
        amount = _distribution([e.amount for e in rows], target.amount, self.settings.window_min_observations,
                               unavailable_reason)
        # Compare the target day's elapsed prefix with the same time-of-day prefix on complete
        # historical days. Keep complete calendar-day counts separately for interpretation.
        frequency = _distribution(same_time_counts, float(current_day_count),
                                  self.settings.window_min_observations, unavailable_reason)
        calendar_frequency = _distribution(full_day_counts, None, self.settings.window_min_observations,
                                           unavailable_reason)
        intervals = [
            (b.event_time - a.event_time).total_seconds() / 60
            for a, b in zip(rows, rows[1:]) if b.event_time > a.event_time
        ]
        previous = max((e for e in prior if e.event_time < as_of), key=lambda e: e.event_time, default=None)
        observed_interval = ((as_of - previous.event_time).total_seconds() / 60) if previous else None
        interarrival = _distribution(intervals, observed_interval, self.settings.window_min_observations,
                                     unavailable_reason)
        hours = [0] * 24
        weekdays = [0] * 7
        for event in rows:
            hours[event.event_time.hour] += 1
            weekdays[event.event_time.weekday()] += 1
        hour_buckets = [FraudDnaTimeBucket(bucket=i, count=count, share=count / len(rows) if rows else 0.0)
                        for i, count in enumerate(hours)]
        weekday_buckets = [FraudDnaWeekdayBucket(bucket=i, count=count,
                                                   share=count / len(rows) if rows else 0.0)
                           for i, count in enumerate(weekdays)]
        most_recent = max((e.event_time for e in rows), default=None)
        minutes_since = ((as_of - most_recent).total_seconds() / 60) if most_recent else None

        recent_rate = prior_rate = freq_change = amount_change = product_tv = None
        prev_start = as_of - timedelta(days=days * 2)
        if prev_start >= manifest.coverage_start_at:
            previous_rows = [e for e in prior if prev_start <= e.event_time < start]
            recent_rate = len(rows) / days
            prior_rate = len(previous_rows) / days
            freq_change = _relative_change(recent_rate, prior_rate)
            if rows and previous_rows:
                amount_change = _relative_change(float(np.median([e.amount for e in rows])),
                                                 float(np.median([e.amount for e in previous_rows])))
                product_tv = _product_mix_tv(rows, previous_rows)

        return FraudDnaWindowProfile(
            window_days=days, window_start=start, as_of=as_of, evaluated=unavailable_reason is None,
            reason=unavailable_reason, n_events=len(rows), active_days=len({e.event_time.date() for e in rows}),
            amount=amount, daily_frequency=frequency, calendar_daily_frequency=calendar_frequency,
            frequency_observed_unit="events_in_calendar_day_prefix",
            frequency_elapsed_fraction=elapsed_fraction,
            interarrival_minutes=interarrival,
            hour_distribution=hour_buckets, weekday_distribution=weekday_buckets,
            minutes_since_previous_event=minutes_since, recent_frequency_per_day=recent_rate,
            prior_frequency_per_day=prior_rate, frequency_change_ratio=freq_change,
            amount_change_ratio=amount_change, product_mix_total_variation=product_tv,
        )


def _target_matches_manifest(event: FraudDnaEvent, manifest: FraudDnaSourceManifest) -> bool:
    return (event.source_id == manifest.source_id and event.source_version == manifest.source_version
            and event.identifier_namespace == manifest.identifier_namespace
            and event.pseudonymization_version == manifest.pseudonymization_version
            and event.key_version == manifest.key_version)


def _profile_state(prior: list[FraudDnaEvent], as_of: datetime, settings: FraudDnaConfig) -> FraudDnaProfileState:
    if not prior:
        return FraudDnaProfileState(state="NEW", reason="no_prior_events", n_observations=0,
                                    history_age_days=0, last_event_at=None)
    first, last = prior[0].event_time, prior[-1].event_time
    age = max(0.0, (as_of - first).total_seconds() / 86400)
    idle = max(0.0, (as_of - last).total_seconds() / 86400)
    if idle > settings.stale_after_days:
        state, reason = "STALE", "stale_profile"
    elif len(prior) < settings.min_observations:
        state, reason = "INSUFFICIENT", "minimum_observations"
    elif age < settings.min_history_days:
        state, reason = "INSUFFICIENT", "minimum_history_age"
    else:
        state, reason = "ACTIVE", None
    return FraudDnaProfileState(state=state, reason=reason, n_observations=len(prior),
                                history_age_days=age, last_event_at=last)


def _distribution(values: list[float], observed: float | None, minimum: int,
                  coverage_reason: str | None) -> FraudDnaDistribution:
    n = len(values)
    if coverage_reason == "source_coverage_insufficient":
        return FraudDnaDistribution(n=n, observed=observed, scale_method="none", evaluated=False,
                                    reason="source_coverage_insufficient")
    if n < minimum:
        return FraudDnaDistribution(n=n, observed=observed, scale_method="none", evaluated=False,
                                    reason="insufficient_observations")
    arr = np.asarray(values, dtype=np.float64)
    median = float(np.median(arr))
    mad = float(np.median(np.abs(arr - median)))
    q1, q3 = (float(x) for x in np.quantile(arr, [0.25, 0.75], method="linear"))
    iqr = q3 - q1
    if observed is None:
        return FraudDnaDistribution(n=n, median=median, mad=mad, q1=q1, q3=q3, iqr=iqr,
                                    scale_method="none", evaluated=False, reason="no_observation")
    if mad > 0:
        z = 0.6745 * (observed - median) / mad
        method = "mad"
    elif iqr > 0:
        z = (observed - median) / (iqr / 1.349)
        method = "iqr"
    else:
        return FraudDnaDistribution(n=n, median=median, mad=mad, q1=q1, q3=q3, iqr=iqr,
                                    observed=observed, scale_method="none", evaluated=False,
                                    reason="zero_mad_and_iqr")
    if not math.isfinite(z):
        return FraudDnaDistribution(n=n, median=median, mad=mad, q1=q1, q3=q3, iqr=iqr,
                                    observed=observed, scale_method="none", evaluated=False,
                                    reason="zero_mad_and_iqr")
    return FraudDnaDistribution(n=n, median=median, mad=mad, q1=q1, q3=q3, iqr=iqr,
                                observed=observed, robust_z=float(z), scale_method=method, evaluated=True)


def _frequency_samples(events: list[FraudDnaEvent], start: datetime,
                       as_of: datetime) -> tuple[list[float], list[float]]:
    """Return complete calendar-day counts and same-time-of-day prefixes for historical days."""
    calendar_counts: list[float] = []
    prefix_counts: list[float] = []
    day = start.date()
    last_day = as_of.date()
    while day < last_day:
        day_start = datetime.combine(day, datetime.min.time(), tzinfo=start.tzinfo)
        day_end = day_start + timedelta(days=1)
        if day_start >= start and day_end <= as_of:
            day_events = [event for event in events if event.event_time.date() == day]
            calendar_counts.append(float(len(day_events)))
            cutoff = (as_of.hour, as_of.minute, as_of.second, as_of.microsecond)
            prefix_counts.append(float(sum(
                (event.event_time.hour, event.event_time.minute, event.event_time.second,
                 event.event_time.microsecond) < cutoff for event in day_events)))
        day += timedelta(days=1)
    return calendar_counts, prefix_counts


def _relative_change(recent: float, prior: float) -> float | None:
    if prior == 0:
        return None
    value = (recent - prior) / abs(prior)
    return float(value) if math.isfinite(value) else None


def _product_mix_tv(recent: list[FraudDnaEvent], prior: list[FraudDnaEvent]) -> float | None:
    r = [e.product for e in recent if e.product is not None]
    p = [e.product for e in prior if e.product is not None]
    if not r or not p:
        return None
    cats = {"goods", "services", "cash", "digital", "fuel", "other"}
    return float(sum(abs(r.count(c) / len(r) - p.count(c) / len(p)) for c in cats) / 2)


def _novelty(prior: list[FraudDnaEvent], target: FraudDnaEvent, state: FraudDnaProfileState,
             manifest: FraudDnaSourceManifest, as_of: datetime, settings: FraudDnaConfig) -> FraudDnaNovelty:
    coverage_start = as_of - timedelta(days=90)
    if coverage_start < manifest.coverage_start_at or state.state not in {"ACTIVE", "STALE"}:
        return FraudDnaNovelty(evaluable=False, reason="insufficient_profile")
    rows = [e for e in prior if coverage_start <= e.event_time < as_of]
    if len(rows) < settings.min_observations:
        return FraudDnaNovelty(evaluable=False, reason="insufficient_profile")

    def is_new(value: str | None, attr: str) -> bool | None:
        if value is None:
            return None
        historical = {getattr(e, attr) for e in rows if getattr(e, attr) is not None}
        return value not in historical if historical else None

    fields = (target.card_id, target.device_id, target.region_id, target.product)
    missing = any(v is None for v in fields)
    return FraudDnaNovelty(card_new=is_new(target.card_id, "card_id"),
                           device_new=is_new(target.device_id, "device_id"),
                           region_new=is_new(target.region_id, "region_id"),
                           product_new=is_new(target.product, "product"), evaluable=True,
                           reason="attribute_missing" if missing else None)


def target_from_transaction(
    *, event_id: str, entity_id: str, event_time: datetime, amount: float,
    product: str | None, card_id: str | None, device_id: str | None, region_id: str | None,
    manifest: FraudDnaSourceManifest,
) -> FraudDnaEvent:
    """Construct a target event while binding it to the explicitly validated source namespace."""
    return FraudDnaEvent(event_id=event_id, entity_id=entity_id, event_time=event_time, amount=amount,
                         product=product if product in {"goods", "services", "cash", "digital", "fuel", "other",
                                                        "W", "C", "H", "R", "S"}
                         else "other" if product is not None else None,
                         card_id=card_id, device_id=device_id, region_id=region_id,
                         identifier_namespace=manifest.identifier_namespace,
                         pseudonymization_version=manifest.pseudonymization_version,
                         key_version=manifest.key_version, source_id=manifest.source_id,
                         source_version=manifest.source_version)
