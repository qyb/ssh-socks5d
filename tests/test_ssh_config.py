"""SSH 配置解析的单元测试。"""

from pathlib import Path

import pytest

from ssh_socks5d.ssh_config import ConfigError, load_config


def write_config(tmp_path, text: str):
    path = tmp_path / "config"
    path.write_text(text, encoding="utf-8")
    return path


def test_missing_file_uses_defaults(tmp_path):
    settings = load_config("myserver", tmp_path / "nonexistent")
    assert settings.hostname == "myserver"
    assert settings.port == 22
    assert settings.user  # 本地用户名


def test_basic_block(tmp_path):
    path = write_config(tmp_path, """\
Host myserver
  HostName real.example.org
  User alice
  Port 2222
""")
    settings = load_config("myserver", path)
    assert settings.hostname == "real.example.org"
    assert settings.user == "alice"
    assert settings.port == 2222


def test_wildcard_and_first_value_wins(tmp_path):
    path = write_config(tmp_path, """\
Host *.example.org
  User first
  Port 2223

Host a.example.org
  User second
""")
    settings = load_config("a.example.org", path)
    assert settings.user == "first"
    assert settings.port == 2223


def test_unmatched_block_ignored(tmp_path):
    path = write_config(tmp_path, """\
Host other
  User bob
  ProxyCommand nc %h %p
""")
    # other 块不生效，ProxyCommand 不报错
    settings = load_config("myserver", path)
    assert settings.hostname == "myserver"


def test_proxycommand_in_matching_block_rejected(tmp_path):
    path = write_config(tmp_path, """\
Host *
  ProxyCommand nc %h %p
""")
    with pytest.raises(ConfigError):
        load_config("myserver", path)


def test_proxyjump_rejected(tmp_path):
    path = write_config(tmp_path, """\
Host myserver
  ProxyJump jump-host
""")
    with pytest.raises(ConfigError):
        load_config("myserver", path)


def test_match_rejected(tmp_path):
    path = write_config(tmp_path, """\
Match host myserver
  User eve
""")
    with pytest.raises(ConfigError):
        load_config("myserver", path)


def test_identity_and_certificate_lists(tmp_path):
    path = write_config(tmp_path, """\
Host myserver
  IdentityFile ~/.ssh/id_a
  IdentityFile ~/.ssh/id_b
  CertificateFile ~/.ssh/cert_a
""")
    settings = load_config("myserver", path)
    home = str(Path.home())
    assert settings.identity_files == [
        f"{home}/.ssh/id_a", f"{home}/.ssh/id_b",
    ]
    assert settings.certificate_files == [f"{home}/.ssh/cert_a"]


def test_keepalive_options(tmp_path):
    path = write_config(tmp_path, """\
Host myserver
  ServerAliveInterval 15
  ServerAliveCountMax 4
""")
    settings = load_config("myserver", path)
    assert settings.keepalive_interval == 15
    assert settings.keepalive_count_max == 4


def test_comments_and_equals_syntax(tmp_path):
    path = write_config(tmp_path, """\
# 注释
Host myserver
  Port=2225
  User = dave
""")
    settings = load_config("myserver", path)
    assert settings.port == 2225
    assert settings.user == "dave"


def test_invalid_port_rejected(tmp_path):
    path = write_config(tmp_path, """\
Host myserver
  Port 99999
""")
    with pytest.raises(ConfigError):
        load_config("myserver", path)


def test_quoted_values(tmp_path):
    path = write_config(tmp_path, """\
Host "my server"
  User bob
""")
    settings = load_config("my server", path)
    assert settings.user == "bob"
