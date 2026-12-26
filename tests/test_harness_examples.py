import tomllib
from pathlib import Path

from evi.config import KernelConfig

ROOT = Path(__file__).resolve().parents[1]


def test_stock_kernel_template_has_no_hardcoded_external_cli_harnesses(tmp_path: Path) -> None:
    template = (ROOT / "templates/kernel.example.toml").read_text(encoding="utf-8")
    raw = tomllib.loads(template)
    assert raw.get("harnesses", {}) == {}
    assert list(raw.get("profiles", {})) == ["text_only"]
    assert raw["profiles"]["text_only"]["harness"] == "native_lite"

    cfg = KernelConfig.from_dict(tmp_path, raw)
    assert cfg.harnesses == {}
    assert cfg.profiles["text_only"].harness == "native_lite"

