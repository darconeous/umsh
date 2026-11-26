"""Reading a committed source tree.

Both the global database and the test fixture are compiled from a directory
with this shape, so the fixture exercises the real loading code rather than a
simplified stand-in:

    <root>/policy.yaml
    <root>/extracts/iata-locations.csv
    <root>/extracts/commercial-airport-candidates.csv
    <root>/extracts/boundaries/country/<ISO2>.geojson
    <root>/extracts/boundaries/us-state/<USPS>.geojson
    <root>/classifications/commercial-airports.yaml
    <root>/metros/metros.yaml
    <root>/custom/regions.yaml
    <root>/communities/<pack>/pack.yaml
    <root>/communities/<pack>/regions.yaml
    <root>/overrides/overrides.yaml

Nothing here reads `<root>/vendor/`: the build consumes committed files only.
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from shapely.geometry import shape
from shapely.geometry.base import BaseGeometry

from .model import Site

IATA_LOCATIONS_COLUMNS = [
    "iata",
    "ident",
    "type",
    "name",
    "latitude_deg",
    "longitude_deg",
    "iso_country",
    "iso_region",
    "municipality",
    "scheduled_service",
]

COMMERCIAL_CANDIDATE_COLUMNS = [
    "iata",
    "name",
    "latitude_deg",
    "longitude_deg",
    "iso_country",
    "municipality",
    "type",
    "scheduled_service",
]


class SourceError(ValueError):
    """A source file is missing, malformed, or internally inconsistent."""


@dataclass
class ClassificationOverride:
    iata: str
    commercial: bool
    reason: str
    evidence: tuple[str, ...] = ()


@dataclass
class MetroDefinition:
    region_id: str
    iata: str
    name: str
    country: str
    geometry: BaseGeometry
    expansion_m: int | None
    interpretation: str | None
    confidence: str | None
    source_name: str | None


@dataclass
class CustomDefinition:
    region_id: str
    name: str
    radio_name: str
    geometry: BaseGeometry
    expansion_m: int | None
    priority: int
    allow_short_code: bool
    notes: str | None


@dataclass
class OverrideDefinition:
    override_id: str
    layer: str
    operation: str
    target: str | None
    geometry: BaseGeometry
    priority: int
    reason: str


@dataclass
class BoundaryFeature:
    code: str
    name: str
    geometry: BaseGeometry
    feature_id: str | None


@dataclass
class SourceTree:
    root: Path
    sites: list[Site] = field(default_factory=list)
    commercial_candidates: set[str] = field(default_factory=set)
    classifications: dict[str, ClassificationOverride] = field(default_factory=dict)
    metros: list[MetroDefinition] = field(default_factory=list)
    customs: list[CustomDefinition] = field(default_factory=list)
    overrides: list[OverrideDefinition] = field(default_factory=list)
    countries: list[BoundaryFeature] = field(default_factory=list)
    states: list[BoundaryFeature] = field(default_factory=list)


def _read_csv(path: Path, expected: list[str]) -> list[dict[str, str]]:
    """Read an extract, skipping its provenance header.

    Extracts are machine-written and carry a `#` comment block naming the
    source they came from, so that a file in a diff can be traced without
    consulting the lock.
    """
    if not path.exists():
        return []
    lines = [line for line in path.read_text().splitlines() if not line.startswith("#")]
    reader = csv.DictReader(lines)
    if reader.fieldnames != expected:
        raise SourceError(f"{path} has columns {reader.fieldnames}, expected {expected}")
    return list(reader)


def load_geojson(path: Path) -> BaseGeometry:
    if not path.exists():
        raise SourceError(f"missing geometry file {path}")
    document = json.loads(path.read_text())
    kind = document.get("type")
    if kind == "FeatureCollection":
        features = document.get("features", [])
        if len(features) != 1:
            raise SourceError(f"{path} holds {len(features)} features; expected exactly one")
        return shape(features[0]["geometry"])
    if kind == "Feature":
        return shape(document["geometry"])
    if kind in {"Polygon", "MultiPolygon"}:
        return shape(document)
    raise SourceError(f"{path} is a {kind!r}; only Polygon or MultiPolygon geometry is accepted")


def _load_manifest(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    document = yaml.safe_load(path.read_text())
    return document if isinstance(document, dict) else {}


# How far a pack region may poke past its declared area of influence before
# the build refuses it. Generous enough for simplification wobble and a
# hand-drawn edge, far too small to annex anywhere.
COMMUNITY_CONTAINMENT_TOLERANCE_M = 250.0


def _load_communities(communities: Path, tree: SourceTree) -> None:
    """Load community region packs into the custom layer.

    A pack is a directory a local group maintains: a manifest declaring the
    pack and its area of influence, and regions defined against it. One
    invariant makes the delegation safe—nothing a pack defines may escape
    its declared area—so inside the fence the pack's file is authoritative
    and outside it the pack cannot say anything. Everything a pack adds
    compiles as an ordinary custom region; packs add regions, they never
    reshape the global layers.
    """
    if not communities.is_dir():
        return
    for pack_dir in sorted(path for path in communities.iterdir() if path.is_dir()):
        manifest = _load_manifest(pack_dir / "pack.yaml")
        if not manifest:
            raise SourceError(f"{pack_dir} has no pack.yaml")
        pack_id = str(manifest.get("id") or "")
        if pack_id != pack_dir.name:
            raise SourceError(
                f"{pack_dir / 'pack.yaml'} declares id {pack_id!r}; it must equal the "
                f"directory name {pack_dir.name!r}"
            )
        influence_rel = manifest.get("influence")
        if not influence_rel:
            raise SourceError(f"{pack_dir / 'pack.yaml'} declares no area of influence")
        influence = load_geojson((pack_dir / influence_rel).resolve())
        # Containment is judged against a slightly grown influence area, so
        # simplification wobble on a shared edge is not an offense.
        fence = influence.buffer(COMMUNITY_CONTAINMENT_TOLERANCE_M / 111_320.0)
        enabled = bool(manifest.get("enabled", True))

        prefix = f"custom:{pack_id}/"
        loaded: dict[str, BaseGeometry] = {}
        for entry in _load_manifest(pack_dir / "regions.yaml").get("regions") or []:
            region_id = str(entry["id"])
            if not region_id.startswith(prefix):
                raise SourceError(
                    f"{pack_dir}: region id {region_id!r} must start with {prefix!r}—"
                    "the prefix is what keeps packs from colliding with each other "
                    "or with the root custom regions"
                )
            geometry = load_geojson((pack_dir / entry["geometry"]).resolve())
            if not geometry.within(fence):
                raise SourceError(
                    f"{pack_dir}: region {region_id!r} escapes the pack's declared "
                    "area of influence; a pack is authoritative inside its fence "
                    "and silent outside it"
                )
            parent = entry.get("parent")
            if parent is not None:
                if str(parent) not in loaded:
                    raise SourceError(
                        f"{pack_dir}: region {region_id!r} names parent {parent!r}, "
                        "which is not defined earlier in the same pack—order "
                        "parents before children"
                    )
                fenced_parent = loaded[str(parent)].buffer(
                    COMMUNITY_CONTAINMENT_TOLERANCE_M / 111_320.0
                )
                if not geometry.within(fenced_parent):
                    raise SourceError(
                        f"{pack_dir}: region {region_id!r} escapes its parent {parent!r}"
                    )
            loaded[region_id] = geometry
            if not enabled:
                continue
            tree.customs.append(
                CustomDefinition(
                    region_id=region_id,
                    name=entry["name"],
                    radio_name=entry.get("radio_name", entry["name"]),
                    geometry=geometry,
                    expansion_m=entry.get("expansion_m"),
                    priority=int(entry.get("priority", 0)),
                    allow_short_code=bool(entry.get("allow_short_code", False)),
                    notes=(entry.get("source") or {}).get("notes"),
                )
            )


def load(root: Path) -> SourceTree:
    tree = SourceTree(root=root)
    extracts = root / "extracts"

    seen: dict[str, Site] = {}
    for row in _read_csv(extracts / "iata-locations.csv", IATA_LOCATIONS_COLUMNS):
        site = Site(
            iata=row["iata"],
            name=row["name"],
            latitude=float(row["latitude_deg"]),
            longitude=float(row["longitude_deg"]),
            kind=row["type"],
            iso_country=row["iso_country"],
            iso_region=row["iso_region"],
            municipality=row["municipality"],
            scheduled_service=row["scheduled_service"] == "yes",
            source_id=row["ident"],
        )
        if site.iata in seen:
            raise SourceError(
                f"duplicate IATA code {site.iata} in iata-locations.csv "
                f"({seen[site.iata].source_id} and {site.source_id}); "
                "the update pass must resolve this, never pick one arbitrarily"
            )
        seen[site.iata] = site
        tree.sites.append(site)

    candidates_path = extracts / "commercial-airport-candidates.csv"
    for row in _read_csv(candidates_path, COMMERCIAL_CANDIDATE_COLUMNS):
        tree.commercial_candidates.add(row["iata"])

    classifications = _load_manifest(root / "classifications" / "commercial-airports.yaml")
    for iata, entry in (classifications.get("overrides") or {}).items():
        tree.classifications[iata.upper()] = ClassificationOverride(
            iata=iata.upper(),
            commercial=bool(entry["commercial"]),
            reason=str(entry.get("reason", "")),
            evidence=tuple(entry.get("evidence", ())),
        )

    metros_path = root / "metros" / "metros.yaml"
    for entry in _load_manifest(metros_path).get("metros") or []:
        geometry_path = (metros_path.parent / entry["geometry"]).resolve()
        country = str(entry.get("country") or "")
        if len(country) != 2 or not (country.isascii() and country.isalpha() and country.isupper()):
            raise SourceError(
                f"{metros_path}: metro {entry['id']!r} needs a country, "
                f"an ISO 3166-1 alpha-2 code; got {country!r}"
            )
        tree.metros.append(
            MetroDefinition(
                region_id=entry["id"],
                iata=entry["iata"].upper(),
                name=entry["name"],
                country=country,
                geometry=load_geojson(geometry_path),
                expansion_m=entry.get("expansion_m"),
                interpretation=entry.get("interpretation"),
                confidence=entry.get("confidence"),
                source_name=(entry.get("source") or {}).get("name"),
            )
        )

    custom_path = root / "custom" / "regions.yaml"
    for entry in _load_manifest(custom_path).get("regions") or []:
        geometry_path = (custom_path.parent / entry["geometry"]).resolve()
        tree.customs.append(
            CustomDefinition(
                region_id=entry["id"],
                name=entry["name"],
                radio_name=entry.get("radio_name", entry["name"]),
                geometry=load_geojson(geometry_path),
                expansion_m=entry.get("expansion_m"),
                priority=int(entry.get("priority", 0)),
                allow_short_code=bool(entry.get("allow_short_code", False)),
                notes=(entry.get("source") or {}).get("notes"),
            )
        )

    _load_communities(root / "communities", tree)

    overrides_path = root / "overrides" / "overrides.yaml"
    for entry in _load_manifest(overrides_path).get("overrides") or []:
        geometry_path = (overrides_path.parent / entry["geometry"]).resolve()
        tree.overrides.append(
            OverrideDefinition(
                override_id=entry["id"],
                layer=entry["layer"],
                operation=entry["operation"],
                target=entry.get("target"),
                geometry=load_geojson(geometry_path),
                priority=int(entry.get("priority", 0)),
                reason=str(entry.get("reason", "")),
            )
        )

    tree.countries = _load_boundaries(extracts / "boundaries" / "country")
    tree.states = _load_boundaries(extracts / "boundaries" / "us-state")
    return tree


def _load_boundaries(directory: Path) -> list[BoundaryFeature]:
    if not directory.is_dir():
        return []
    features: list[BoundaryFeature] = []
    for path in sorted(directory.glob("*.geojson")):
        document = json.loads(path.read_text())
        properties = document.get("properties", {}) if isinstance(document, dict) else {}
        features.append(
            BoundaryFeature(
                code=path.stem.upper(),
                name=properties.get("name", path.stem),
                geometry=load_geojson(path),
                feature_id=properties.get("source_feature_id"),
            )
        )
    return features
