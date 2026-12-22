"""Unit tests for local offline credential hygiene PyO3 bindings."""

from __future__ import annotations

import re

import pytest

import hier_config
from hier_config.exceptions import HierConfigError
from hier_config.experimental import (
    CredentialDeployError,
    CredentialFinding,
    CredentialScanReport,
    DecryptionResult,
    EncryptionResult,
    RedactionResult,
    decrypt_credentials,
    encrypt_credentials,
    redact_credentials,
    redact_credentials_plain,
    scan_credentials,
    validate_deployable,
)
from hier_config.models import Platform

HEX_KEY_V1 = "0123456789abcdef" * 4
HEX_KEY_V2 = "fedcba9876543210" * 4
RAW_BYTES_KEY = bytes(range(32))

IOS_CONFIG_R1 = """\
hostname R1
!
username admin privilege 15 secret SuperSecretAdmin1!
snmp-server community PublicReadOnly RO
snmp-server user netops grp v3 auth sha AuthPass99 priv aes 128 PrivPass88
interface GigabitEthernet0/0
 description Peer link with password in description text
 ip address 10.0.0.1 255.255.255.252
router bgp 65001
 neighbor 10.0.0.2 remote-as 65002
 neighbor 10.0.0.2 password BgpPeerSharedKey!
"""

IOS_CONFIG_R2 = """\
hostname R2
!
router bgp 65002
 neighbor 10.0.0.1 remote-as 65001
 neighbor 10.0.0.1 password BgpPeerSharedKey!
"""

CLEAN_IOS_CONFIG = """\
hostname CLEAN1
!
interface Loopback0
 description Management loopback
 ip address 192.0.2.1 255.255.255.255
"""


def test_experimental_exports_and_root_isolation() -> None:
    """Credential helpers live under ``hier_config.experimental``, not root."""
    assert issubclass(CredentialDeployError, HierConfigError)
    for name in (
        "scan_credentials",
        "redact_credentials",
        "encrypt_credentials",
        "decrypt_credentials",
        "validate_deployable",
        "CredentialDeployError",
    ):
        assert name not in hier_config.__all__
        assert not hasattr(hier_config, name)


def test_scan_credentials_returns_structured_findings_without_leaking_secrets() -> None:
    """Scanning returns line, kind, vendor_syntax, and safe masked previews."""
    report = scan_credentials(IOS_CONFIG_R1, Platform.CISCO_IOS)
    assert isinstance(report, CredentialScanReport)
    assert not report.clean
    assert report.deployable
    assert report.raw_secret_count == len(report.findings)
    assert report.raw_secret_count >= 5
    assert report.placeholder_count == 0
    assert report.redaction_policy_version

    for finding in report.findings:
        assert isinstance(finding, CredentialFinding)
        assert finding.line >= 1
        assert finding.end > finding.start
        assert finding.kind in {
            "local_and_aaa",
            "routing_and_fhrp",
            "vpn_and_crypto",
            "management_and_telemetry",
        }
        assert finding.vendor_syntax in {
            "cleartext",
            "cisco_type7",
            "junos_type9",
            "vendor_hash",
            "base64_or_pem",
            "unknown",
        }
        assert "<REDACTED>" in finding.masked_preview
        # Neither the finding's secret nor adjacent secrets on the same line may leak.
        for raw_secret in (
            "SuperSecretAdmin1!",
            "PublicReadOnly",
            "AuthPass99",
            "PrivPass88",
            "BgpPeerSharedKey!",
        ):
            assert raw_secret not in finding.masked_preview

    # Multi-secret SNMPv3 line masks BOTH auth and priv secrets in masked_preview.
    snmp_v3_findings = [f for f in report.findings if f.line == 5]
    assert len(snmp_v3_findings) == 2
    for finding in snmp_v3_findings:
        assert finding.masked_preview.count("<REDACTED>") == 2


def test_scan_credentials_accepts_string_platform_and_clean_config() -> None:
    """String platform names work and clean configs have zero findings."""
    report = scan_credentials(CLEAN_IOS_CONFIG, "cisco_ios")
    assert report.clean
    assert report.deployable
    assert report.raw_secret_count == 0
    assert report.placeholder_count == 0
    assert report.findings == ()
    assert report.placeholders == ()


def test_scan_credentials_rejects_unknown_platform() -> None:
    """Unknown platform names fail closed with ValueError."""
    with pytest.raises(ValueError, match="unknown platform"):
        scan_credentials(CLEAN_IOS_CONFIG, "not_a_real_platform")


def test_redact_credentials_preserves_equality_across_two_configs() -> None:
    """Identical secrets across R1 and R2 produce identical ``$HC_HMAC$`` tokens."""
    r1 = redact_credentials(IOS_CONFIG_R1, Platform.CISCO_IOS, HEX_KEY_V1, key_id=1)
    r2 = redact_credentials(IOS_CONFIG_R2, Platform.CISCO_IOS, HEX_KEY_V1, key_id=1)
    assert isinstance(r1, RedactionResult)
    assert isinstance(r2, RedactionResult)
    assert r1.key_version == 1
    assert r2.key_version == 1
    assert r1.secrets_redacted >= 5
    assert r2.secrets_redacted == 1

    # Raw secrets must be completely absent from redacted output.
    for raw_secret in (
        "SuperSecretAdmin1!",
        "PublicReadOnly",
        "AuthPass99",
        "PrivPass88",
        "BgpPeerSharedKey!",
    ):
        assert raw_secret not in r1.redacted_text
    assert "BgpPeerSharedKey!" not in r2.redacted_text

    # Interface description must not be over-scrubbed.
    assert "description Peer link with password in description text" in r1.redacted_text

    # BGP neighbor password HMAC token must be identical on R1 and R2.
    r1_bgp_line = next(
        line
        for line in r1.redacted_text.splitlines()
        if "neighbor 10.0.0.2 password" in line
    )
    r2_bgp_line = next(
        line
        for line in r2.redacted_text.splitlines()
        if "neighbor 10.0.0.1 password" in line
    )
    r1_token = r1_bgp_line.split()[-1]
    r2_token = r2_bgp_line.split()[-1]
    assert r1_token.startswith("$HC_HMAC$v1:")
    assert r1_token == r2_token

    # Re-scanning redacted text reports clean=True, deployable=False.
    rescan = scan_credentials(r1.redacted_text, Platform.CISCO_IOS)
    assert rescan.clean
    assert not rescan.deployable
    assert rescan.raw_secret_count == 0
    assert rescan.placeholder_count == r1.secrets_redacted

    # Redaction is idempotent.
    r1_again = redact_credentials(
        r1.redacted_text, Platform.CISCO_IOS, HEX_KEY_V1, key_id=1
    )
    assert r1_again.secrets_redacted == 0
    assert r1_again.redacted_text == r1.redacted_text


def test_redact_credentials_key_version_and_key_separation() -> None:
    """Different keys or key_ids produce distinct ``$HC_HMAC$`` tokens."""
    res_k1 = redact_credentials(IOS_CONFIG_R2, Platform.CISCO_IOS, HEX_KEY_V1, key_id=1)
    res_k2 = redact_credentials(IOS_CONFIG_R2, Platform.CISCO_IOS, HEX_KEY_V2, key_id=1)
    res_v2 = redact_credentials(
        IOS_CONFIG_R2, Platform.CISCO_IOS, HEX_KEY_V1, key_id="v2"
    )
    res_label_a = redact_credentials(
        IOS_CONFIG_R2, Platform.CISCO_IOS, "passphrase", key_id="prod-a"
    )
    res_label_b = redact_credentials(
        IOS_CONFIG_R2, Platform.CISCO_IOS, "passphrase", key_id="prod-b"
    )
    assert "$HC_HMAC$v1:" in res_k1.redacted_text
    assert "$HC_HMAC$v2:" in res_v2.redacted_text
    assert res_v2.key_version == 2
    assert res_k1.redacted_text != res_k2.redacted_text
    assert res_k1.redacted_text != res_v2.redacted_text
    assert res_label_a.redacted_text != res_label_b.redacted_text


def test_redact_credentials_plain_requires_no_key() -> None:
    """Plain redaction replaces secrets with ``<REDACTED>`` and no key version."""
    result = redact_credentials_plain(IOS_CONFIG_R2, Platform.CISCO_IOS)
    assert result.secrets_redacted == 1
    assert result.key_version is None
    assert "BgpPeerSharedKey!" not in result.redacted_text
    assert "<REDACTED>" in result.redacted_text


def test_encrypt_and_decrypt_credentials_round_trip() -> None:
    """Encrypting and decrypting recovers the exact original configuration."""
    enc = encrypt_credentials(
        IOS_CONFIG_R1, Platform.CISCO_IOS, RAW_BYTES_KEY, key_id=2
    )
    assert isinstance(enc, EncryptionResult)
    assert enc.key_version == 2
    assert enc.secrets_encrypted >= 5
    assert "$HC_ENC$v2:" in enc.encrypted_text
    assert "SuperSecretAdmin1!" not in enc.encrypted_text
    assert "BgpPeerSharedKey!" not in enc.encrypted_text

    # Nonces are randomized across invocations.
    enc_second = encrypt_credentials(
        IOS_CONFIG_R1, Platform.CISCO_IOS, RAW_BYTES_KEY, key_id=2
    )
    assert enc_second.encrypted_text != enc.encrypted_text

    dec = decrypt_credentials(enc.encrypted_text, RAW_BYTES_KEY, key_id=2)
    assert isinstance(dec, DecryptionResult)
    assert dec.secrets_decrypted == enc.secrets_encrypted
    assert dec.decrypted_text == IOS_CONFIG_R1

    # repr must never disclose hydrated plaintext.
    rendered_repr = repr(dec)
    assert "<REDACTED>" in rendered_repr
    assert "SuperSecretAdmin1!" not in rendered_repr
    assert "BgpPeerSharedKey!" not in rendered_repr


def test_encrypt_decrypt_with_named_key_id_label() -> None:
    """Named string key_id labels round-trip and reject mismatched labels."""
    enc = encrypt_credentials(
        IOS_CONFIG_R2, Platform.CISCO_IOS, "local-passphrase", key_id="dc1-key"
    )
    dec = decrypt_credentials(enc.encrypted_text, "local-passphrase", key_id="dc1-key")
    assert dec.decrypted_text == IOS_CONFIG_R2

    with pytest.raises(ValueError, match="authentication failed"):
        decrypt_credentials(enc.encrypted_text, "local-passphrase", key_id="dc2-key")


def test_decrypt_credentials_fails_closed_on_wrong_key_version_or_tamper() -> None:
    """Decryption rejects wrong key, wrong version, and tampered ciphertext."""
    enc = encrypt_credentials(IOS_CONFIG_R2, Platform.CISCO_IOS, HEX_KEY_V1, key_id=3)

    # Wrong key version -> UnknownKeyVersion
    with pytest.raises(ValueError, match="unknown credential key version"):
        decrypt_credentials(enc.encrypted_text, HEX_KEY_V1, key_id=1)

    # Wrong key -> AuthenticationFailed
    with pytest.raises(ValueError, match="authentication failed"):
        decrypt_credentials(enc.encrypted_text, HEX_KEY_V2, key_id=3)

    # Tampered ciphertext -> AuthenticationFailed
    match = re.search(
        r"\$HC_ENC\$v3:[A-Za-z0-9_-]+:([A-Za-z0-9_-]+)", enc.encrypted_text
    )
    assert match is not None
    ct = match.group(1)
    flipped = ("A" if ct[0] != "A" else "B") + ct[1:]
    tampered = enc.encrypted_text.replace(ct, flipped, 1)
    with pytest.raises(ValueError, match="authentication failed"):
        decrypt_credentials(tampered, HEX_KEY_V1, key_id=3)


def test_key_and_key_id_validation_fails_closed() -> None:
    """Empty keys or invalid key_id values raise ValueError / TypeError."""
    with pytest.raises(ValueError, match="must not be empty"):
        redact_credentials(IOS_CONFIG_R2, Platform.CISCO_IOS, "")
    with pytest.raises(ValueError, match="must not be empty"):
        redact_credentials(IOS_CONFIG_R2, Platform.CISCO_IOS, b"")
    with pytest.raises(ValueError, match=">= 1"):
        redact_credentials(IOS_CONFIG_R2, Platform.CISCO_IOS, HEX_KEY_V1, key_id=0)
    with pytest.raises(ValueError, match=">= 1"):
        encrypt_credentials(IOS_CONFIG_R2, Platform.CISCO_IOS, HEX_KEY_V1, key_id="v0")
    with pytest.raises(ValueError, match="must not be empty"):
        decrypt_credentials(IOS_CONFIG_R2, HEX_KEY_V1, key_id="   ")
    with pytest.raises(TypeError, match="key_id must be int, str, or None"):
        redact_credentials(IOS_CONFIG_R2, Platform.CISCO_IOS, HEX_KEY_V1, key_id=True)


def test_validate_deployable_accepts_clean_and_rejects_placeholders() -> None:
    """``validate_deployable`` passes clean configs and fails closed on placeholders."""
    validate_deployable(CLEAN_IOS_CONFIG)
    validate_deployable(IOS_CONFIG_R1)

    hmac_redacted = redact_credentials(
        IOS_CONFIG_R2, Platform.CISCO_IOS, HEX_KEY_V1
    ).redacted_text
    with pytest.raises(CredentialDeployError, match="deployment blocked"):
        validate_deployable(hmac_redacted)

    encrypted = encrypt_credentials(
        IOS_CONFIG_R2, Platform.CISCO_IOS, HEX_KEY_V1
    ).encrypted_text
    with pytest.raises(CredentialDeployError, match="deployment blocked"):
        validate_deployable(encrypted)

    plain_redacted = redact_credentials_plain(
        IOS_CONFIG_R2, Platform.CISCO_IOS
    ).redacted_text
    with pytest.raises(CredentialDeployError, match="deployment blocked"):
        validate_deployable(plain_redacted)

    with pytest.raises(CredentialDeployError, match="deployment blocked"):
        validate_deployable("username admin secret $HC_REF$kv/net/admin|1[pw]\n")
