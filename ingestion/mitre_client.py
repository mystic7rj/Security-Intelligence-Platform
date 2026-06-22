"""
MITRE ATT&CK Enterprise client.

Loads the ATT&CK Enterprise matrix via *mitreattack-python* and caches
the result as JSON so subsequent runs avoid the network round-trip.
"""

import hashlib
import json
import logging
from pathlib import Path
from typing import Any

import requests
from mitreattack.stix20 import MitreAttackData

from config.settings import get_settings

logger = logging.getLogger(__name__)

_CACHE_FILENAME = "mitre_cache.json"
# Official MITRE ATT&CK Enterprise STIX bundle (downloaded on demand so the
# ~45 MB file does not need to be committed to source control).
_ATTACK_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)
_DOWNLOAD_TIMEOUT = 120


class MitreClient:
    """Read-only interface to the MITRE ATT&CK Enterprise matrix.

    Args:
        cache_dir: Directory where the cache file is stored.
                   Defaults to ``data/raw`` from project settings.
    """

    def __init__(self, cache_dir: Path | None = None) -> None:
        if cache_dir is None:
            cache_dir = get_settings().DATA_DIR
        self._cache_dir = Path(cache_dir).resolve()
        self._cache_dir.mkdir(parents=True, exist_ok=True)
        self._cache_path = self._cache_dir / _CACHE_FILENAME
        self._techniques: list[dict] | None = None
        self._tactics: list[dict] | None = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_all_techniques(self) -> list[dict]:
        """Return every Enterprise technique as a flat dict."""
        self._ensure_loaded()
        assert self._techniques is not None
        return list(self._techniques)

    def get_technique_by_id(self, tech_id: str) -> dict | None:
        """Look up a single technique by its ATT&CK ID (e.g. ``T1059``)."""
        self._ensure_loaded()
        assert self._techniques is not None
        tech_id_upper = tech_id.upper().strip()
        for t in self._techniques:
            if t.get("id", "").upper() == tech_id_upper:
                return dict(t)
        return None

    def get_tactics(self) -> list[dict]:
        """Return all Enterprise tactics."""
        self._ensure_loaded()
        assert self._tactics is not None
        return list(self._tactics)

    # ------------------------------------------------------------------
    # Cache management
    # ------------------------------------------------------------------

    def _ensure_loaded(self) -> None:
        """Load from cache if valid, otherwise fetch and cache."""
        if self._techniques is not None:
            return

        if self._cache_path.exists() and self._validate_cache():
            self._load_from_cache()
        else:
            self._fetch_and_cache()

    def _validate_cache(self) -> bool:
        """Check cache file integrity (valid JSON with expected keys)."""
        try:
            raw = self._cache_path.read_text(encoding="utf-8")
            data = json.loads(raw)
            if not isinstance(data, dict):
                return False
            if "techniques" not in data or "tactics" not in data:
                return False
            if not isinstance(data["techniques"], list):
                return False
            if not isinstance(data["tactics"], list):
                return False
            # Verify checksum
            stored_checksum = data.get("checksum", "")
            payload = json.dumps(
                {"techniques": data["techniques"], "tactics": data["tactics"]},
                sort_keys=True,
            )
            expected = hashlib.sha256(payload.encode()).hexdigest()
            if stored_checksum != expected:
                logger.warning("Cache checksum mismatch — will re-fetch.")
                return False
            return True
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("Cache validation failed: %s", exc)
            return False

    def _load_from_cache(self) -> None:
        """Populate in-memory structures from the cache file."""
        logger.info("Loading MITRE ATT&CK data from cache: %s", self._cache_path)
        raw = self._cache_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        self._techniques = data["techniques"]
        self._tactics = data["tactics"]

    @staticmethod
    def _download_stix_bundle(dest: Path) -> None:
        """Download the Enterprise ATT&CK STIX bundle to *dest*.

        Streams to a temporary file and renames on success so a partial
        download can never be mistaken for a complete one.
        """
        logger.info("Downloading MITRE ATT&CK STIX bundle from %s", _ATTACK_STIX_URL)
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        try:
            with requests.get(
                _ATTACK_STIX_URL, stream=True, timeout=_DOWNLOAD_TIMEOUT
            ) as response:
                response.raise_for_status()
                with open(tmp, "wb") as fh:
                    for chunk in response.iter_content(chunk_size=1 << 16):
                        if chunk:
                            fh.write(chunk)
            tmp.replace(dest)
        except Exception as exc:  # noqa: BLE001
            tmp.unlink(missing_ok=True)
            raise RuntimeError(
                "Failed to download enterprise-attack.json. Download it manually "
                f"from {_ATTACK_STIX_URL} and place it in the project root."
            ) from exc
        logger.info("Saved MITRE STIX bundle to %s", dest)

    def _fetch_and_cache(self) -> None:
        """Download Enterprise ATT&CK STIX bundle, flatten, and cache."""
        stix_path = Path(__file__).resolve().parent.parent / "enterprise-attack.json"
        if not stix_path.exists():
            self._download_stix_bundle(stix_path)
        logger.info("Loading MITRE ATT&CK Enterprise data from %s", stix_path)
        attack_data = MitreAttackData(str(stix_path))

        # --- Techniques ---------------------------------------------------
        techniques_raw = attack_data.get_techniques(remove_revoked_deprecated=True)
        self._techniques = [self._flatten_technique(t, attack_data) for t in techniques_raw]

        # --- Tactics ------------------------------------------------------
        tactics_raw = attack_data.get_tactics(remove_revoked_deprecated=True)
        self._tactics = [self._flatten_tactic(t) for t in tactics_raw]

        # --- Write cache --------------------------------------------------
        payload = json.dumps(
            {"techniques": self._techniques, "tactics": self._tactics},
            sort_keys=True,
        )
        checksum = hashlib.sha256(payload.encode()).hexdigest()
        cache_obj = {
            "techniques": self._techniques,
            "tactics": self._tactics,
            "checksum": checksum,
        }
        self._cache_path.write_text(
            json.dumps(cache_obj, indent=2), encoding="utf-8"
        )
        logger.info("MITRE cache written to %s", self._cache_path)

    # ------------------------------------------------------------------
    # Flattening helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _flatten_technique(tech: Any, attack_data: MitreAttackData) -> dict:
        """Convert a STIX technique object to a plain dict."""
        tech_id = ""
        ext_refs = getattr(tech, "external_references", [])
        for ref in ext_refs:
            if hasattr(ref, "source_name") and ref.source_name == "mitre-attack":
                tech_id = getattr(ref, "external_id", "")
                break

        # Resolve kill-chain phases to tactic short-names
        phases = getattr(tech, "kill_chain_phases", [])
        tactics = [
            p.phase_name for p in phases
            if hasattr(p, "phase_name")
        ]

        platforms = list(getattr(tech, "x_mitre_platforms", []))
        detection = getattr(tech, "x_mitre_detection", "") or ""

        return {
            "id": tech_id,
            "name": getattr(tech, "name", ""),
            "description": getattr(tech, "description", "") or "",
            "tactic": tactics,
            "detection": detection,
            "platforms": platforms,
        }

    @staticmethod
    def _flatten_tactic(tactic: Any) -> dict:
        """Convert a STIX tactic object to a plain dict."""
        tactic_id = ""
        ext_refs = getattr(tactic, "external_references", [])
        for ref in ext_refs:
            if hasattr(ref, "source_name") and ref.source_name == "mitre-attack":
                tactic_id = getattr(ref, "external_id", "")
                break

        return {
            "id": tactic_id,
            "name": getattr(tactic, "name", ""),
            "description": getattr(tactic, "description", "") or "",
            "short_name": getattr(tactic, "x_mitre_shortname", ""),
        }
