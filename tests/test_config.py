from pathlib import Path

from judol_hunter.config import load_config


def test_load_config_uses_dotenv_contact_when_process_value_is_blank(
    tmp_path: Path,
    monkeypatch,
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("HUNTER_TEAM_CONTACT=team@example.test\n", encoding="utf-8")
    monkeypatch.setenv("HUNTER_TEAM_CONTACT", " ")

    config = load_config(env_path=env_file)

    assert config.team_contact == "team@example.test"


def test_load_config_preserves_non_empty_process_contact(
    tmp_path: Path,
    monkeypatch,
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("HUNTER_TEAM_CONTACT=file@example.test\n", encoding="utf-8")
    monkeypatch.setenv("HUNTER_TEAM_CONTACT", "process@example.test")

    config = load_config(env_path=env_file)

    assert config.team_contact == "process@example.test"


def test_load_config_finds_project_env_outside_current_directory(
    tmp_path: Path,
    monkeypatch,
) -> None:
    project_root = tmp_path / "project"
    package_dir = project_root / "judol_hunter"
    package_dir.mkdir(parents=True)
    (project_root / ".env").write_text(
        "HUNTER_TEAM_CONTACT=team@example.test\n",
        encoding="utf-8",
    )
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    monkeypatch.chdir(outside_dir)
    monkeypatch.setattr(
        "judol_hunter.config.__file__",
        str(package_dir / "config.py"),
    )
    monkeypatch.delenv("HUNTER_TEAM_CONTACT", raising=False)

    config = load_config()

    assert config.team_contact == "team@example.test"
