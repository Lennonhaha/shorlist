"""Registered identifiers read by rule: each name in a dated IANA registry copy -> the algorithms it names.

The rules and the sources are data, in schema/registries.yaml. This module applies them:

    decompose(registry, name)  -> {"components": [...], "unnamed": [...]} or None (not decomposed)
    table(registry)            -> every assigned name of the registry with its decomposition
    name_in(text, registry)    -> the registered name a catalogue literal carries (longest match)
    check_rows(rows)           -> problems: a registry_id row whose expected family (or size) is not a
                                  component of its name
    stats(rows)                -> per registry: names, decomposed, with a quantum-axis component, and how
                                  many of those names the catalogue has positive rows for

A component is {family, part, parameter, size}; family is a key of schema/families.yaml. A part of a name
outside that vocabulary is kept as {family: None, token} and never guessed.
"""
from __future__ import annotations

import csv
import hashlib
import re
from functools import lru_cache
from pathlib import Path

import yaml

from .catalogue import ROOT, load_families

RULES = ROOT / "schema" / "registries.yaml"
# The registry a catalogue row cites (by the URL fragment of its source) -> key in registries.yaml.
CITED_AS = {"tls-parameters-4": "tls-cipher-suites", "tls-parameters-8": "tls-supported-groups",
            "tls-signaturescheme": "tls-signature-schemes",
            "web-signature-encryption-algorithms": "jose-algorithms"}
NOT_ASSIGNED = ("Unassigned", "Reserved", "Private")


@lru_cache
def spec() -> dict:
    return yaml.safe_load(RULES.read_text(encoding="utf-8"))["registries"]


def local_copy(registry: str) -> Path:
    return ROOT / spec()[registry]["local"]


def sha256(registry: str) -> str:
    return hashlib.sha256(local_copy(registry).read_bytes()).hexdigest()


@lru_cache
def entries(registry: str) -> list[dict]:
    """Assigned names of the registry copy: {name, description, line}."""
    s = spec()[registry]
    text = local_copy(registry).read_text(encoding="utf-8")
    rows = list(csv.reader(text.splitlines(keepends=True)))
    out = []
    for r in rows[1:]:
        if len(r) <= s["name_column"]:
            continue
        name = r[s["name_column"]].strip()
        if not name or name.startswith(NOT_ASSIGNED):
            continue
        out.append({"name": name, "description": r[1] if s["name_column"] == 0 else "", "line": ",".join(r)})
    return out


def _fill(template: dict, m: re.Match) -> dict:
    out = {"family": template.get("family"), "part": template["part"]}
    for k in ("parameter", "size", "token"):
        if k in template:
            v = template[k]
            if isinstance(v, str):
                v = m.expand(v)
                if k == "size":
                    v = int(v)
            out[k] = v
    return out


def _components(templates: list[dict], m: re.Match) -> list[dict]:
    return [_fill(t, m) for t in templates]


def _first(rules: list[dict], text: str, *, prefix: bool = False):
    for rule in rules:
        m = (re.match if prefix else re.fullmatch)(rule["match"], text)
        if m:
            return rule, m
    return None, None


def _suite(s: dict, name: str) -> list[dict] | None:
    if not name.startswith("TLS_"):
        return None
    m = re.fullmatch(s["tls13_integrity_only"]["match"], name)
    if m:
        return _components(s["tls13_integrity_only"]["components"], m)
    if "_WITH_" in name:
        kx, rest = name[4:].split("_WITH_", 1)
        if kx not in s["key_exchange"]:
            return None
        out = [dict(c) for c in s["key_exchange"][kx]]
    else:  # TLS 1.3 (RFC 8446 B.4) and later AEAD-only suites: no key exchange in the name
        rest, out = name[4:], []
    rule, m = _first(s["cipher"], rest, prefix=True)
    if not rule:
        return None
    mac = rest[m.end():].lstrip("_")
    if mac not in s["mac"]:
        return None
    return out + _components(rule["components"], m) + [dict(c) for c in s["mac"][mac]]


def _hpke(s: dict, description: str) -> list[dict] | None:
    m = re.search(r"DHKEM\(([^,]+),.*and (\S+) AEAD", description)
    if not m or m.group(1) not in s["hpke"]["kem"] or m.group(2) not in s["hpke"]["aead"]:
        return None
    return [dict(s["hpke"]["kem"][m.group(1)]), dict(s["hpke"]["aead"][m.group(2)])]


@lru_cache
def _decompose(registry: str, name: str, description: str = "") -> tuple | None:
    s = spec()[registry]
    if name in s.get("not_algorithms", []):
        return ()
    if registry == "tls-cipher-suites":
        comps = _suite(s, name)
    else:
        rule, m = _first(s["rules"], name)
        if not rule:
            comps = None
        elif rule.get("from_description") == "hpke":
            comps = _hpke(s, description)
        else:
            comps = _components(rule["components"], m)
    return None if comps is None else tuple(tuple(sorted(c.items())) for c in comps)


def decompose(registry: str, name: str) -> dict | None:
    """The components of one registered name; None if no rule reads it. A name that names no algorithm
    (a signalling suite, JOSE `none` and `dir`) decomposes to no components."""
    desc = next((e["description"] for e in entries(registry) if e["name"] == name), "")
    t = _decompose(registry, name, desc)
    if t is None:
        return None
    comps = [dict(c) for c in t]
    return {"components": [c for c in comps if c["family"]],
            "unnamed": [c["token"] for c in comps if not c["family"]]}


def table(registry: str) -> list[dict]:
    return [{"name": e["name"], "line": e["line"], "decomposition": decompose(registry, e["name"])}
            for e in entries(registry)]


def families_of(d: dict | None) -> list[str]:
    return [] if not d else [c["family"] for c in d["components"]]


def cited_registry(row: dict) -> str | None:
    """The registry of registries.yaml a registry_id row cites, if any."""
    if row.get("form_kind") != "registry_id":
        return None
    urls = " ".join(s.get("url", "") for s in row.get("source", []))
    for frag, reg in CITED_AS.items():
        if frag in urls:
            return reg
    return None


@lru_cache
def _names(registry: str) -> tuple[str, ...]:
    return tuple(sorted((e["name"] for e in entries(registry)), key=len, reverse=True))


def name_in(text: str, registry: str) -> str | None:
    """The longest registered name standing alone in `text` (letter-and-digit lookarounds, not \\b: names
    glue their parts with `_`, and `_` is a word character)."""
    for n in _names(registry):
        if n in ("none", "dir"):
            continue
        if re.search(r"(?<![A-Za-z0-9_\-+])" + re.escape(n) + r"(?![A-Za-z0-9_\-+])", text):
            return n
    return None


def row_components(row: dict) -> dict | None:
    """For a registry_id row citing one of the registries: {registry, name, families}; None otherwise."""
    reg = cited_registry(row)
    if not reg:
        return None
    name = name_in(row["literal"], reg)
    d = decompose(reg, name) if name else None
    return {"registry": reg, "name": name, "families": families_of(d), "components": d["components"] if d else []}


def check_rows(rows: list[dict]) -> list[str]:
    """A registry_id row citing a registry here must carry a name of that registry's copy, and its expected
    family must be a component of the name, with the same size where both pin one."""
    problems = []
    for row in rows:
        rc = row_components(row)
        if rc is None:
            continue
        if not rc["name"]:
            problems.append(f"{row['id']}: no name of {rc['registry']} in the literal")
            continue
        exp = row["expected"]
        same = [c for c in rc["components"] if c["family"] == exp["family"]]
        if not same:
            problems.append(f"{row['id']}: {exp['family']} is not a component of {rc['name']} ({rc['families']})")
        elif isinstance(exp["size"], int) and not any(c.get("size") in (exp["size"], None) for c in same):
            problems.append(f"{row['id']}: size {exp['size']} is not the size {rc['name']} pins")
    return problems


def stats(rows: list[dict], root: Path = ROOT) -> dict:
    """Per registry: assigned names, decomposed, with a quantum-axis component, and how many of the latter
    have a positive row in the catalogue."""
    fams = load_families(root)
    covered: dict[str, set] = {r: set() for r in spec()}
    row_count: dict[str, int] = {r: 0 for r in spec()}
    for row in rows:
        rc = row_components(row)
        if rc and rc["name"]:
            row_count[rc["registry"]] += 1
            if not row["negative"]:
                covered[rc["registry"]].add(rc["name"])
    out = {}
    for reg, s in spec().items():
        t = table(reg)
        quantum = [x["name"] for x in t if any(fams.get(f, {}).get("axis") == "quantum"
                                                for f in families_of(x["decomposition"]))]
        out[reg] = {
            "title": s["title"], "date_read": s["date_read"], "sha256": sha256(reg),
            "names": len(t),
            "decomposed": sum(x["decomposition"] is not None for x in t),
            "not_decomposed": sorted(x["name"] for x in t if x["decomposition"] is None),
            "with_quantum_component": len(quantum),
            "quantum_names_with_a_positive_row": len(covered[reg] & set(quantum)),
            "catalogue_rows": row_count[reg],
        }
    return out
