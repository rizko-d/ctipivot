import json

from cti_agent.attack_map import AttackMapper, _variants


def _write_bundle(tmp_path):
    bundle = {
        "objects": [
            {
                "type": "attack-pattern",
                "id": "ap--1",
                "name": "Command and Scripting Interpreter",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
            },
            {"type": "malware", "id": "mal--1", "name": "Cobalt Strike"},
            {
                "type": "relationship",
                "relationship_type": "uses",
                "source_ref": "mal--1",
                "target_ref": "ap--1",
            },
        ]
    }
    path = tmp_path / "enterprise-attack.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    return path


def test_lookup_by_variant(tmp_path):
    mapper = AttackMapper(bundle_path=_write_bundle(tmp_path))
    assert mapper.load()
    techniques = mapper.lookup("win.cobaltstrike")
    assert len(techniques) == 1
    assert techniques[0]["technique_id"] == "T1059"
    assert techniques[0]["name"] == "Command and Scripting Interpreter"


def test_lookup_unknown_name(tmp_path):
    mapper = AttackMapper(bundle_path=_write_bundle(tmp_path))
    assert mapper.load()
    assert mapper.lookup("totally-unknown-malware") == []


def test_load_missing_bundle(tmp_path):
    mapper = AttackMapper(bundle_path=tmp_path / "missing.json")
    assert mapper.load() is False


def test_variants():
    variants = _variants("win.cobaltstrike")
    assert "cobaltstrike" in variants
    assert "win cobaltstrike" in variants
    assert "cobalt strike" in _variants("Cobalt Strike")
