"""Pengujian integrasi entry point Anggota 3."""

from __future__ import annotations

from main import run_mitm_scenario, run_normal_scenario


def test_skenario_normal_berhasil(capsys) -> None:
    assert run_normal_scenario() is True

    output = capsys.readouterr().out
    assert "HANDSHAKE NORMAL BERHASIL" in output
    assert "session key Alice dan Bob identik" in output
    assert "pesan berhasil diterima" in output


def test_skenario_mitm_dibatalkan(capsys) -> None:
    assert run_mitm_scenario() is False

    output = capsys.readouterr().out
    assert "SERANGAN MITM TERDETEKSI" in output
    assert "Secure channel terbentuk: False" in output
