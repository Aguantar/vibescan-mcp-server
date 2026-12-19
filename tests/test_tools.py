import json

import pytest

from vibescan_mcp.tools import rules, scan


@pytest.fixture
def project(tmp_path, monkeypatch):
    """A project directory the server was started in, with an isolated home."""
    root = tmp_path / "project"
    root.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv(scan.ALLOWED_ROOTS_ENV, raising=False)
    monkeypatch.chdir(root)
    return root


def run(path=".", min_severity="info"):
    return json.loads(scan.run(str(path), min_severity))


def test_scans_working_directory_and_subdirectory(project):
    (project / "sub").mkdir()
    (project / "sub" / "app.py").write_text("eval(x)\n")
    assert "DANGER-CODE" in {i["rule"] for i in run()["issues"]}
    assert "DANGER-CODE" in {i["rule"] for i in run("sub")["issues"]}


@pytest.mark.parametrize("path", ["..", "../outside", "/"])
def test_rejects_paths_outside_working_directory(project, path):
    (project.parent / "outside").mkdir()
    assert "outside the allowed directories" in run(path)["error"]


def test_rejects_sibling_sharing_name_prefix(project):
    sibling = project.parent / "project-other"
    sibling.mkdir()
    assert "outside the allowed directories" in run(sibling)["error"]


def test_rejects_symlink_escape(project):
    outside = project.parent / "outside"
    outside.mkdir()
    (project / "link").symlink_to(outside)
    assert "outside the allowed directories" in run("link")["error"]


def test_does_not_follow_symlinks_during_scan(project):
    outside = project.parent / "outside"
    outside.mkdir()
    (outside / "app.py").write_text("eval(x)\n")
    (project / "link").symlink_to(outside)
    (project / "app.py").symlink_to(outside / "app.py")
    assert "DANGER-CODE" not in {i["rule"] for i in run()["issues"]}


def test_env_var_allows_extra_directories(project, monkeypatch):
    extra = project.parent / "extra"
    extra.mkdir()
    assert "error" in run(extra)
    monkeypatch.setenv(scan.ALLOWED_ROOTS_ENV, str(extra))
    assert "error" not in run(extra)
    assert "error" not in run(project)


def test_home_is_not_allowed_implicitly(project, monkeypatch):
    home = project.parent / "home"
    monkeypatch.chdir(home)
    assert "outside the allowed directories" in run()["error"]
    monkeypatch.setenv(scan.ALLOWED_ROOTS_ENV, str(home))
    assert "error" not in run()


def test_filesystem_root_is_not_allowed_implicitly(project, monkeypatch):
    monkeypatch.chdir("/")
    assert "outside the allowed directories" in run()["error"]


def test_issue_list_is_capped_but_counts_are_complete(project):
    (project / "app.py").write_text("eval(x)\n" * (scan.MAX_ISSUES + 50))
    result = run()
    assert len(result["issues"]) == scan.MAX_ISSUES
    assert result["total_issues"] >= scan.MAX_ISSUES + 50
    assert sum(result["severity_counts"].values()) == result["total_issues"]
    assert result["truncated"] is True


def test_small_result_is_not_truncated(project):
    assert run()["truncated"] is False


def test_response_never_contains_secret_values(project):
    # Assembled at runtime so this file itself does not trip secret scanners.
    aws = "AKIA" + "Q7RZ3XKM2VWB9TLD"
    github = "ghp_" + "a8Kd92LmXq7ZtR4vWc1Yb6Nf3Hs5Jp0GuEoT"
    password = "Zx9" + "vTq4Lm2Rk8"
    secrets = [aws, github, password]
    body = "".join(f'{name} = "{value}"\n' for name, value in
                   [("aws_key", aws), ("github_token", github), ("password", password)])
    db_url = f"postgres://admin:{password}@db.internal:5432/app"

    files = {
        "app.py": body + f'DB = "{db_url}"\n',
        "config.py": body,
        "README.md": body,
        ".env": f"NEXT_PUBLIC_SECRET_KEY={aws}\nPASSWORD={password}\n",
        "docker-compose.yml": f"POSTGRES_PASSWORD: {password}\n",
        ".github/workflows/ci.yml": f'token: "{github}"\n',
        ".npmrc": f"//registry.npmjs.org/:_authToken={github}\n",
        ".pgpass": f"db:5432:app:admin:{password}\n",
        "Info.plist": f"<key>api_key</key><string>{aws}</string>\n",
        "dump.sql": f"INSERT INTO users VALUES ('{password}');\n",
    }
    for name, content in files.items():
        target = project / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    raw = scan.run(".", "info")
    found = {i["rule"] for i in json.loads(raw)["issues"]}
    assert {"SECRET-HARDCODED", "SECRET-CONFIG", "SECRET-DOC", "SECRET-ENV",
            "SECRET-INFRA", "SECRET-CICD"} <= found
    for secret in secrets:
        assert secret not in raw


def test_every_rule_has_a_description():
    result = json.loads(rules.run())
    assert result["total"] == len(result["rules"]) > 0
    for rule in result["rules"]:
        assert rule["description"], rule["id"]
        assert not rule["description"].startswith(("Rule ", rule["id"]))


def test_versions_agree():
    import tomllib
    from pathlib import Path

    import vibescan_mcp

    root = Path(__file__).parent.parent
    version = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]
    server = json.loads((root / "server.json").read_text())
    assert vibescan_mcp.__version__ == version
    assert server["version"] == version
    assert [p["version"] for p in server["packages"]] == [version]


def test_server_starts_and_registers_tools():
    import asyncio

    from vibescan_mcp import server

    tools = asyncio.run(server.mcp.list_tools())
    assert {t.name for t in tools} == {"vibescan_scan", "vibescan_rules"}
