"""Every value the env file gets is one line that each of its readers reads
back as it was written: no character a reader splits a line on
(str.splitlines breaks on CR, LF, the rest of C0, DEL, C1 such as U+0085,
U+2028 and U+2029) and no ``${``, the env loader's variable syntax
(core.envfile.unsafe_value, on every write and on a secret's keyring route
too); a backslash only inside double quotes, where the readers decode it
alike (core.envfile._line). A provider field also holds no quote at either
end (core.llm_setup.field_error). The config pages refuse before their first
write, and bin/atlas-secret set --env writes through the same writer.
Invented values only."""
from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import envfile
from core import llm_setup as ls

BREAKS = ["\n", "\r", "\x00", "\t", "\x7f", "\x85", " ", " "]


@pytest.fixture
def env_file(tmp_path):
    p = tmp_path / ".env"
    p.write_text("ATLAS_PROVIDERS=gw\nOTHER=1\n", encoding="utf-8")
    return p


@pytest.mark.parametrize("ch", BREAKS)
def test_the_writer_refuses_a_value_that_would_be_two_lines(env_file, ch):
    before = env_file.read_bytes()
    with pytest.raises(ValueError, match="nothing was written"):
        envfile.set_values(env_file, {"ATLAS_PROVIDER_GW_MODEL": f"model-a{ch}INJECTED=1"})
    assert env_file.read_bytes() == before


@pytest.mark.parametrize("key", ["A-B", "A=B", "1A", "A B", ""])
def test_the_writer_refuses_a_key_that_is_no_variable_name(env_file, key):
    with pytest.raises(ValueError):
        envfile.set_values(env_file, {key: "1"})


def test_a_plain_value_is_written(env_file):
    envfile.set_values(env_file, {"ATLAS_PROVIDER_GW_MODEL": "vendor/model-a:free"})
    assert "ATLAS_PROVIDER_GW_MODEL=vendor/model-a:free" in env_file.read_text()


# What the env loader would read as a variable; the last one also needs
# quotes, which do not stop the loader.
EXPANDED = ["k-a${ATLAS_T_X}b", "k-a${ATLAS_T_X:-d}b", "k-a${", " k-a${ATLAS_T_X} #b"]


@pytest.mark.parametrize("value", EXPANDED)
def test_the_writer_refuses_a_value_the_loader_would_expand(env_file, value):
    before = env_file.read_bytes()
    with pytest.raises(ValueError, match="nothing was written") as refused:
        envfile.set_values(env_file, {"ATLAS_T_KEY": value})
    assert env_file.read_bytes() == before
    assert "k-a" not in str(refused.value)      # the reason never repeats the value


@pytest.mark.parametrize("store_in", ["env", "keyring"])
@pytest.mark.parametrize("value", ["k-a${ATLAS_T_X}b", "k-a\nb"])
def test_a_secret_is_refused_on_both_routes_before_anything_is_stored(env_file, monkeypatch, store_in, value):
    before = env_file.read_bytes()
    monkeypatch.delenv("ATLAS_T_KEY", raising=False)
    monkeypatch.delenv("ATLAS_USE_KEYRING", raising=False)
    calls = []
    monkeypatch.setattr(envfile.subprocess, "run",
                        lambda *a, **k: calls.append(a) or SimpleNamespace(returncode=0, stderr=""))
    with pytest.raises(ValueError, match="nothing was written"):
        envfile.save_secret_value(env_file.parent, env_file, "ATLAS_T_KEY", value, store_in)
    assert calls == [] and env_file.read_bytes() == before
    assert "ATLAS_T_KEY" not in os.environ and "ATLAS_USE_KEYRING" not in os.environ


def test_a_line_already_holding_the_variable_syntax_survives_another_keys_write(tmp_path):
    env = tmp_path / ".env"
    kept = "ATLAS_T_REF=${ATLAS_T_X}/sub\nATLAS_T_Q='${ATLAS_T_X:-d}'\n"
    env.write_text(kept + "ATLAS_T_B=old\n", encoding="utf-8")
    envfile.set_values(env, {"ATLAS_T_B": "new", "ATLAS_T_C": "1"})
    assert env.read_text(encoding="utf-8") == kept + "ATLAS_T_B=new\nATLAS_T_C=1\n"


def _choice(**kw):
    base = dict(preset_id="custom", name="gw", base_url="https://llm.example.com/v1", model="model-a")
    return ls.SetupChoice(**{**base, **kw})


@pytest.mark.parametrize("field", ["base_url", "model", "auth_header", "auth_prefix"])
@pytest.mark.parametrize("bad", ["\nX=1", " X=1", "\x85X=1", "${HOME}", "'quoted", "quoted\""])
def test_a_provider_field_that_the_env_file_would_change_is_refused(field, bad):
    good = {"base_url": "https://llm.example.com/v1", "model": "model-a", "auth_header": "X-Gw-Key",
            "auth_prefix": "Token "}
    value = bad if bad.startswith("'") else good[field] + bad
    with pytest.raises(ValueError):
        ls.register_provider_updates(_choice(**{field: value}))


def test_a_header_name_follows_the_profile_rule():
    with pytest.raises(ValueError, match="not a header name"):
        ls.register_provider_updates(_choice(auth_header="X Gw Key"))
    updates = ls.register_provider_updates(_choice(auth_header="X-Gw-Key", auth_prefix="Token "))
    assert updates["ATLAS_PROVIDER_GW_AUTH_HEADER"] == "X-Gw-Key"


def test_the_dashboard_save_refuses_and_writes_nothing(tmp_path, monkeypatch):
    from dashboard import config_llm
    (tmp_path / ".env").write_text("", encoding="utf-8")
    monkeypatch.setattr(config_llm, "_REPO_ROOT", tmp_path)
    monkeypatch.delenv("ATLAS_PROVIDERS", raising=False)
    for data in ({"model": "model-a X=1"}, {"api_key": "k-1\nX=1"}, {"api_key": "k-1${ATLAS_T_X}"}):
        with pytest.raises(config_llm.ConfigError):
            config_llm.save_provider({"name": "gw", "base_url": "https://llm.example.com/v1", "model": "model-a",
                                      "skip_probe": True, "preset_id": "custom", **data})
        assert (tmp_path / ".env").read_text() == ""


def test_provider_use_refuses_a_model_that_breaks_the_line(monkeypatch):
    from agent import cli
    monkeypatch.setenv("ATLAS_PROVIDERS", "gw")
    monkeypatch.setenv("ATLAS_PROVIDER_GW_BASE_URL", "https://llm.example.com/v1")
    monkeypatch.setenv("ATLAS_PROVIDER_GW_API_KEY", "k-1")
    with pytest.raises(SystemExit, match="cannot be saved"):
        cli.cmd_provider_use(SimpleNamespace(name="gw", role="analyst", model="model-a X=1",
                                             no_probe=True, dry_run=True, env=False))


@pytest.mark.parametrize("key", ["k-test\x1bpart", "k-test${ATLAS_T_X}part"])
def test_the_wizard_refuses_a_key_the_env_file_would_change_before_writing(tmp_path, monkeypatch, key):
    from agent import cli
    from core import llm_setup as ls
    env = tmp_path / ".env"
    env.write_text("", encoding="utf-8")
    monkeypatch.setattr("agent.prompts.REPO_ROOT", tmp_path)
    index = next(i for i, p in enumerate(ls.presets(), 1) if p.id == "openrouter")
    monkeypatch.setattr(cli, "_ask", lambda prompt, default="":
                        str(index) if prompt.startswith("Choice") else (default or "m-1"))
    monkeypatch.setattr(cli, "_ask_secret", lambda prompt: key)
    monkeypatch.setattr(cli, "_ask_yn", lambda prompt, default_yes=True: default_yes)
    with pytest.raises(SystemExit, match="cannot be saved"):
        cli.cmd_provider_setup(None)
    assert env.read_text(encoding="utf-8") == ""


# Values read back by the env loader exactly as they were written.
ROUND = ["Token ", "  lead", "a #b", "'quoted'", '"dq"', "back\\slash 'x' ", "plain-1", "", "w\\\\ "]
# A '$' that opens no '${' is no variable to the env loader, and a backslash
# is written in double quotes: both read back as written.
BARE_DOLLAR = ["p$ss", "a$1b", "tail$", "$", "$ATLAS_T_X", "a$$b"]
BACKSLASH = ["a\\b", "tail\\", "\\", "a\\nb", "p$\\{x"]


def test_every_value_reads_back_through_the_loader_as_written(tmp_path, monkeypatch):
    from dotenv import dotenv_values
    env = tmp_path / ".env"
    env.write_text("# a comment\nKEEP=1\n", encoding="utf-8")
    monkeypatch.setenv("ATLAS_T_X", "EXPANDED")
    updates = {f"ATLAS_T{i}": v for i, v in enumerate(ROUND + BARE_DOLLAR + BACKSLASH)}
    envfile.set_values(env, updates)
    assert {k: v for k, v in dotenv_values(env, interpolate=False).items() if k != "KEEP"} == updates
    # As the three loaders read it at a start: variables expanded, one of them set.
    assert {k: v for k, v in dotenv_values(env).items() if k != "KEEP"} == updates
    assert envfile.read_values(env) == {"KEEP": "1", **updates}
    text = env.read_text(encoding="utf-8")
    assert "ATLAS_T6=plain-1\n" in text and 'ATLAS_T0="Token "\n' in text


def test_a_value_is_replaced_in_place_quoted_or_not(tmp_path):
    env = tmp_path / ".env"
    env.write_text("A=1\nB=x\n", encoding="utf-8")
    envfile.set_values(env, {"A": "Token "})
    envfile.set_values(env, {"A": "plain"})
    assert env.read_text(encoding="utf-8") == "A=plain\nB=x\n"


def test_a_secret_loses_a_pastes_edge_whitespace(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("", encoding="utf-8")
    monkeypatch.setenv("ATLAS_TEST_KEY", "")
    assert envfile.save_secret_value(tmp_path, env, "ATLAS_TEST_KEY", "  k-test-1 ", "env") == {"stored": "env"}
    assert envfile.read_values(env) == {"ATLAS_TEST_KEY": "k-test-1"}
    assert envfile.save_secret_value(tmp_path, env, "ATLAS_TEST_KEY", "   ", "env") == {"stored": "skip"}
    assert envfile.read_values(env) == {"ATLAS_TEST_KEY": "k-test-1"}


@pytest.mark.parametrize("value", ["a\\b", "tail\\"])
def test_a_backslash_value_is_written_in_quotes_and_keeps_the_next_line(tmp_path, value):
    """Unquoted, one reader (systemd's EnvironmentFile) drops a backslash
    and joins the next line onto one that ends in it."""
    from dotenv import dotenv_values
    env = tmp_path / ".env"
    env.write_text("ATLAS_T_A=old\nATLAS_T_NEXT=next\n", encoding="utf-8")
    envfile.set_values(env, {"ATLAS_T_A": value})
    first, second = env.read_text(encoding="utf-8").splitlines()
    assert first == 'ATLAS_T_A="' + value.replace("\\", "\\\\") + '"' and second == "ATLAS_T_NEXT=next"
    assert dotenv_values(env) == {"ATLAS_T_A": value, "ATLAS_T_NEXT": "next"}
    assert _read_double_quoted(first) == ("ATLAS_T_A", value)


def _osint(tmp_path, monkeypatch):
    from dashboard import config_osint
    env = tmp_path / ".env"
    env.write_text("KEEP=1\n", encoding="utf-8")
    monkeypatch.setattr(config_osint, "_REPO_ROOT", tmp_path)
    for var in ("MISP_URL", "MISP_API_KEY", "OTX_API_KEY", "ATLAS_USE_KEYRING"):
        monkeypatch.setenv(var, "")           # registered, so a write is undone
        monkeypatch.delenv(var)
    return config_osint, env


@pytest.mark.parametrize("payload", [
    {"url": "https://misp.example.com", "api_key": "k-a${ATLAS_T_X}b", "store_key_in": "env"},
    {"url": "https://misp.example.com", "api_key": "k-a${ATLAS_T_X}b", "store_key_in": "keyring"},
    {"url": "https://misp.example.com/${ATLAS_T_X}", "api_key": "k-misp-1"},
    {"url": "https://misp.example.com", "api_key": "k-a\x1bb"},
])
def test_the_osint_page_refuses_before_its_first_write(tmp_path, monkeypatch, payload):
    config_osint, env = _osint(tmp_path, monkeypatch)
    calls = []
    monkeypatch.setattr(envfile.subprocess, "run",
                        lambda *a, **k: calls.append(a) or SimpleNamespace(returncode=0, stderr=""))
    with pytest.raises(config_osint.ConfigError, match="MISP .* cannot be saved.*Nothing was written") as refused:
        config_osint.save_config({"otx": {"api_key": "k-otx-1"}, "misp": payload})
    assert calls == [] and env.read_bytes() == b"KEEP=1\n"
    assert not {"OTX_API_KEY", "MISP_URL", "MISP_API_KEY"} & set(os.environ)
    assert "k-a" not in str(refused.value) and "misp.example" not in str(refused.value)


def test_the_osint_page_still_takes_a_pasted_key_with_a_line_end(tmp_path, monkeypatch):
    config_osint, env = _osint(tmp_path, monkeypatch)
    saved = config_osint.save_config({"otx": {"api_key": " k-otx-1\n"},
                                      "misp": {"url": "https://misp.example.com", "api_key": ""}})["saved"]
    assert saved == {"otx": {"stored": "env"}, "misp": {"stored": "skip"}}
    assert envfile.read_values(env) == {"KEEP": "1", "OTX_API_KEY": "k-otx-1", "MISP_URL": "https://misp.example.com"}


def test_the_osint_page_shows_a_writers_refusal_its_own_check_missed(tmp_path, monkeypatch):
    config_osint, env = _osint(tmp_path, monkeypatch)
    monkeypatch.setattr(envfile, "unsafe_value", lambda value: None)       # the page's check sees nothing

    def refuse(*a, **k):
        raise ValueError("OTX_API_KEY: refused; nothing was written")
    monkeypatch.setattr(envfile, "save_secret_value", refuse)
    with pytest.raises(config_osint.ConfigError, match="OTX_API_KEY: refused. Any field before it") as refused:
        config_osint.save_config({"misp": {"url": "https://misp.example.com", "api_key": ""},
                                  "otx": {"api_key": "k-otx-1"}})
    # The field before the refused one is stored, so the page does not say
    # that nothing was.
    assert "nothing was written" not in str(refused.value)
    assert envfile.read_values(env) == {"KEEP": "1", "MISP_URL": "https://misp.example.com"}


def _mail(tmp_path, monkeypatch):
    from core import mail
    env = tmp_path / ".env"
    env.write_text("KEEP=1\n", encoding="utf-8")
    monkeypatch.setattr(mail, "_REPO_ROOT", tmp_path)
    for var in ("HOST", "PORT", "USER", "FROM", "STARTTLS", "PASSWORD"):
        monkeypatch.setenv(f"ATLAS_SMTP_{var}", "")
        monkeypatch.delenv(f"ATLAS_SMTP_{var}")
    return mail, env


@pytest.mark.parametrize("data", [
    {"host": "smtp.example.com", "user": "jane.doe", "password": "p-a${ATLAS_T_X}w"},
    {"host": "smtp.example.com\x1b", "user": "jane.doe", "password": "p-a-1"},
])
def test_the_mail_page_refuses_and_writes_nothing(tmp_path, monkeypatch, data):
    mail, env = _mail(tmp_path, monkeypatch)
    with pytest.raises(mail.MailError, match="nothing was written") as refused:
        mail.save_config(data)
    assert env.read_bytes() == b"KEEP=1\n"
    assert not [name for name in os.environ if name.startswith("ATLAS_SMTP_")]
    assert "p-a" not in str(refused.value)


def test_the_mail_page_keeps_a_passwords_edge_whitespace_and_an_empty_one_changes_nothing(tmp_path, monkeypatch):
    mail, env = _mail(tmp_path, monkeypatch)
    mail.save_config({"host": "smtp.example.com", "user": "jane.doe", "password": " p\\w 1 "})
    assert envfile.read_values(env)["ATLAS_SMTP_PASSWORD"] == " p\\w 1 " == os.environ["ATLAS_SMTP_PASSWORD"]
    mail.save_config({"host": "smtp2.example.com", "user": "jane.doe", "password": ""})
    values = envfile.read_values(env)
    assert values["ATLAS_SMTP_PASSWORD"] == " p\\w 1 " and values["ATLAS_SMTP_HOST"] == "smtp2.example.com"


def test_both_pages_answer_a_refusal_with_its_reason(tmp_path, monkeypatch):
    import json
    from dashboard import app
    _osint(tmp_path, monkeypatch)
    _mail(tmp_path, monkeypatch)
    for answer in (app._post_config_osint_save(None, None, {"otx": {"api_key": "k-a${ATLAS_T_X}b"}}),
                   app._post_config_mail_save(None, None, {"host": "smtp.example.com", "password": "p-a${ATLAS_T_X}w"})):
        assert answer.status_code == 400
        assert "'${', which the env loader reads as a variable" in json.loads(answer.body)["error"]


@pytest.mark.parametrize("key", ["k-1\nINJECTED=1", "k-1${ATLAS_T_X}"])
def test_a_key_that_breaks_a_line_is_refused_before_any_check(tmp_path, monkeypatch, key):
    from dashboard import config_llm
    (tmp_path / ".env").write_text("", encoding="utf-8")
    monkeypatch.setattr(config_llm, "_REPO_ROOT", tmp_path)
    probed = []
    monkeypatch.setattr(config_llm, "probe", lambda *a, **k: probed.append(a) or {"ok": True, "models": []})
    with pytest.raises(config_llm.ConfigError, match="API key cannot be saved"):
        config_llm.save_provider({"name": "gw_k", "preset_id": "custom", "base_url": "https://gw.example.com/v1",
                                  "model": "m-1", "api_key": key})
    assert probed == [] and (tmp_path / ".env").read_text(encoding="utf-8") == ""


def _read_double_quoted(line: str) -> tuple[str, str]:
    """A reader independent of python-dotenv, with the double-quote rule of
    the shell and systemd's EnvironmentFile: a backslash takes the next
    character literally. A value not in double quotes is taken as it is."""
    key, raw = line.split("=", 1)
    if not raw.startswith('"'):
        return key, raw
    out, i = [], 1
    while raw[i] != '"':
        if raw[i] == "\\":
            i += 1
        out.append(raw[i])
        i += 1
    assert raw[i + 1:] == "", line
    return key, "".join(out)


@pytest.mark.parametrize("value", ROUND)
def test_a_written_line_reads_back_under_the_shell_and_systemd_rule(value):
    assert _read_double_quoted(envfile._line("ATLAS_T", value)) == ("ATLAS_T", value)


# bin/atlas-secret set --env: the installer's and the terminal's way into the
# same file, so the same writer.

def _secret_set_env(tmp_path, key, typed, env_text="ATLAS_T_A=old\nATLAS_T_NEXT=next\n", linked=False):
    """Run a copy of bin/atlas-secret in a scratch checkout (bin/,
    core/envfile.py, a .env that is a file or a link to one) with ``typed``
    as the line at its prompt. Its .venv/bin/python starts this interpreter
    without site-packages, as a host's bare python3 would be: the writer
    must load from its file with the standard library alone. Returns the
    finished process and the checkout's .env."""
    import shutil
    import subprocess
    import sys
    root = tmp_path / "checkout"
    for sub in ("bin", "core", ".venv/bin"):
        (root / sub).mkdir(parents=True)
    script = root / "bin" / "atlas-secret"
    shutil.copy(Path(__file__).resolve().parents[2] / "bin" / "atlas-secret", script)
    shutil.copy(envfile.__file__, root / "core" / "envfile.py")
    python = root / ".venv" / "bin" / "python"
    python.write_text(f'#!/bin/sh\nexec "{sys.executable}" -S "$@"\n', encoding="utf-8")
    python.chmod(0o755)
    env = root / ".env"
    if linked:
        (tmp_path / "primary.env").write_text(env_text, encoding="utf-8")
        env.symlink_to(tmp_path / "primary.env")
    else:
        env.write_text(env_text, encoding="utf-8")
    proc = subprocess.run([str(script), "set", "--env", key], input=typed.encode("utf-8") + b"\n",
                          capture_output=True, timeout=30,
                          env={"PATH": os.environ["PATH"], "HOME": str(tmp_path)})
    return proc, env


@pytest.mark.parametrize("key, typed, parts", [
    ("ATLAS_T_A", "k-a${ATLAS_T_X}b\\", ("k-a", "ATLAS_T_X")),
    ("ATLAS_T_A", "k-a\x0bATLAS_T_INJ=1", ("k-a", "ATLAS_T_INJ")),
    ("ATLAS-T", "k-plain-1", ("k-plain",)),
], ids=["variable", "line-break", "key-name"])
def test_the_secret_script_refuses_what_the_writer_refuses(tmp_path, key, typed, parts):
    """A value no spelling of the line protects, or a key that is no
    variable name, ends the call: nothing written, and no part of the value
    in what the script prints."""
    proc, env = _secret_set_env(tmp_path, key, typed)
    said = (proc.stdout + proc.stderr).decode("utf-8")
    assert proc.returncode == 1, said
    assert env.read_bytes() == b"ATLAS_T_A=old\nATLAS_T_NEXT=next\n"
    assert "nothing was written" in said and "Wrote" not in said
    assert not [part for part in parts if part in said]


@pytest.mark.parametrize("typed", ["a\\b", "tail\\"])
def test_the_secret_script_writes_a_backslash_value_in_quotes(tmp_path, typed):
    """Written plain, a line ending in a backslash takes the next key's line
    with it under systemd's rule."""
    from dotenv import dotenv_values
    proc, env = _secret_set_env(tmp_path, "ATLAS_T_A", typed)
    assert proc.returncode == 0, proc.stderr
    first, second = env.read_text(encoding="utf-8").splitlines()
    assert first == 'ATLAS_T_A="' + typed.replace("\\", "\\\\") + '"' and second == "ATLAS_T_NEXT=next"
    assert dotenv_values(env) == {"ATLAS_T_A": typed, "ATLAS_T_NEXT": "next"}
    assert _read_double_quoted(first) == ("ATLAS_T_A", typed)


def test_the_secret_script_writes_a_plain_key_where_its_line_stands(tmp_path):
    """A commented line of the key is replaced in place, a pasted edge blank
    is dropped, a .env that is a link stays a link to the file written, and
    the value is not printed."""
    proc, env = _secret_set_env(tmp_path, "ATLAS_T_B", "  k-plain-1 ", linked=True,
                                env_text="ATLAS_T_A=old\n# ATLAS_T_B=\nATLAS_T_NEXT=next\n")
    assert proc.returncode == 0 and b"Wrote ATLAS_T_B" in proc.stdout, proc.stderr
    assert env.is_symlink()
    assert (tmp_path / "primary.env").read_text(encoding="utf-8") == (
        "ATLAS_T_A=old\nATLAS_T_B=k-plain-1\nATLAS_T_NEXT=next\n")
    assert b"k-plain-1" not in proc.stdout + proc.stderr
