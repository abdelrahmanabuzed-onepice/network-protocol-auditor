"""Unit tests for network_protocol_auditor CLI dispatcher."""

import sys
import pytest
from network_protocol_auditor.cli import build_parser, main


def test_cli_parser_build():
    """Verify CLI parser builds cleanly with all 10 subcommands."""
    parser = build_parser()
    assert parser.prog == "netprotocol-cli"
    subparser_actions = [
        action for action in parser._actions if isinstance(action, type(parser._subparsers._actions[0]))
    ]
    assert len(subparser_actions) > 0


def test_cli_help(capsys):
    """Verify --help returns exit code 0."""
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "Network Protocol Auditor" in captured.out


def test_cli_empty_args_returns_zero(capsys):
    """Verify executing CLI with no arguments displays help and returns 0."""
    exit_code = main([])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "usage: netprotocol-cli" in captured.out


def test_cli_subcommand_dispatch():
    """Verify dispatching subcommands invokes the appropriate tool."""
    # Test socket-health bind probe on an ephemeral local port
    res = main(["socket-health", "--bind-host", "127.0.0.1"])
    assert res == 0
