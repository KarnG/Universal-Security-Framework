"""Judges for what open ports gave to a stranger. One row is one port. What was asked stands in `usvaf/asking`.

A port with nobody behind it, or with another service, is none of a judge's business. A port that gave no usable answer
proves nothing, and neither does a field that the asker left out.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from usvaf.truth import Judged, NotProved


def _here(row) -> bool:
    """Whether the service that was asked for has answered at this port."""
    if row["state"] in ("closed", "other"):
        return False
    if row["state"] != "answered":
        raise NotProved(row["note"] or row["state"])
    return True


def _open(row, see) -> Judged | None:
    """Open only when a stranger really got something. The asker notes what that was, and False when it was refused."""
    if not _here(row):
        return None
    got = row["fields.answers_without_login"]
    return Judged(got is False, got or "gives strangers nothing")


svc_amqp_open = svc_consul_open = svc_docker_open = svc_elasticsearch_open = svc_etcd_open = svc_ftp_open = svc_grafana_open = _open
svc_java_debug = svc_jmx_open = svc_jupyter_open = svc_kafka_open = svc_kubelet_open = svc_kubernetes_open = svc_ldap_people = _open
svc_memcached_open = svc_mongodb_open = svc_mqtt_open = svc_node_debug = svc_ntp_open = svc_postgres_open = svc_prometheus_open = _open
svc_redis_open = svc_registry_open = svc_rsync_open = svc_smb_open = svc_snmp_public = svc_telnet_open = svc_tomcat_open = _open
svc_vault_setup = svc_vnc_open = svc_x11_open = svc_zookeeper_open = _open


def _field(name: str, wanted: bool, good: str, bad: str) -> Callable:
    """A judge for one field that is yes or no."""

    def judge(row, see) -> Judged | None:
        if not _here(row):
            return None
        fine = row[f"fields.{name}"] is wanted
        return Judged(fine, good if fine else bad)

    return judge


_clear_text = _field("password_in_clear_text", False, "takes no password without encryption", "takes passwords without encryption")
svc_imap_cleartext = svc_pop3_cleartext = svc_smtp_cleartext = svc_winrm_cleartext = _clear_text
svc_telnet_cleartext = _field("clear_text", False, "encrypted", "nothing is encrypted")
svc_ftp_cleartext = _field("tls", True, "offers TLS", "has no TLS")
svc_mysql_cleartext = _field("tls", True, "offers TLS", "has no TLS")
svc_ldap_hashes = _field("password_hashes_readable", False, "shows no password hash", "shows password hashes")
svc_smb_signing = _field("signing_required", True, "wants signed messages", "takes messages without a signature")
svc_smb_old = _field("smb1", False, "refuses release 1", "takes release 1")
svc_rdp_sign_in_first = _field("sign_in_first", True, "wants the sign-in first", "opens a session before the sign-in")
svc_rdp_old_encryption = _field("old_encryption", False, "refuses the old encryption", "takes the old encryption")
svc_ipmi_cipher_zero = _field("cipher_zero", False, "refuses cipher 0", "opens a session with cipher 0")
svc_ipmi_nameless = _field("anonymous_user", False, "has no user without a name", "has a user without a name")


def svc_postgres_cleartext(row, see) -> Judged | None:
    """ "md5" and "scram" never hand over the password itself. With "none" there is no password."""
    if not _here(row) or (method := row["fields.method_without_tls"]) == "none":
        return None
    if method == "other":
        raise NotProved("a way to sign in that we do not know")
    return Judged(method != "password", f"sign-in without TLS: {method}")


# ---- NFS


def exports(row, see) -> Iterator[dict]:
    """One row for each folder that the mount service names to the portmapper's guests."""
    if not _here(row):
        return
    programs = row["fields.programs"]
    if "mountd" in programs:
        yield from exports_direct(row, see)
    elif "nfs" in programs:
        raise NotProved("this file server has no mount service that could name its folders")


def exports_direct(row, see) -> Iterator[dict]:
    """The same from the mount service itself."""
    if _here(row):
        for export in row["fields.exports"]:
            yield {**export, "everyone": export["path"] in row["fields.exports_to_everyone"]}


def svc_nfs_everyone(row, see) -> Judged:
    return Judged(not row["everyone"], ", ".join(row["clients"]) or "every computer")


svc_nfs_everyone_direct = svc_nfs_everyone

# ---- SSH

_BROKEN = re.compile(
    r"(3des|des|arcfour|blowfish|cast128)-?(cbc|128|256|ctr)?(@.*)?|none|hmac-md5.*|ssh-dss.*"
    r"|diffie-hellman-group1-.*|diffie-hellman-group-exchange-sha1|gss-group1-.*|gss-gex-sha1-.*|rsa1024-.*"
)


def svc_ssh_algorithms(row, see) -> Judged | None:
    """Only what is broken. SHA-1 inside HMAC and old modes of AES are old, and still nobody can use them against a server."""
    if not _here(row):
        return None
    offered = [name for kind in ("exchanges", "host_keys", "ciphers", "macs") for name in row[f"fields.{kind}"]]
    broken = [] if row["fields.protocol"].startswith("2") else ["SSH protocol 1"]
    broken += sorted({name for name in offered if _BROKEN.fullmatch(name)})
    return Judged(not broken, ", ".join(broken) or "nothing broken")


def svc_ssh_password(row, see) -> Judged | None:
    if not _here(row):
        return None
    ways = row["fields.sign_in_with"]
    if "password" not in ways and "keyboard-interactive" in ways:
        raise NotProved("the server offers keyboard-interactive. Does it ask for the password alone there, or for a second factor too?")
    return Judged("password" not in ways, ", ".join(ways))


# ---- TLS


def svc_tls_old(row, see) -> Judged | None:
    if not _here(row):
        return None
    old = row["fields.old_versions"]
    return Judged(not old, ", ".join(old) or "only TLS 1.2 and newer")


def svc_tls_weak(row, see) -> Judged | None:
    if not _here(row):
        return None
    weak = row["fields.weak_ciphers"]
    return Judged(not weak, ", ".join(weak) or "no broken cipher")


def svc_tls_expired(row, see) -> Judged | None:
    if not _here(row):
        return None
    days, until = row["fields.days_left"], row["fields.until"]
    return Judged(days >= 0, f"valid until {until}" if days >= 0 else f"ended on {until}")


_SMALLEST_KEY = {"RSA": 2048, "EC": 224}


def svc_tls_certificate(row, see) -> Judged | None:
    """Nobody checks the signature of a certificate that signed itself, so there its age does not matter."""
    if not _here(row):
        return None
    kind, bits, signature = row["fields.key"], row["fields.key_bits"], row["fields.signature"]
    forged = signature in ("md5", "sha1") and not row["fields.self_signed"]
    return Judged(bits >= _SMALLEST_KEY[kind] and not forged, f"{kind} key of {bits} bits, signed with {signature}")


# ---- web pages


def _shows_pages(row) -> bool:
    """A server that wants a certificate from us shows no page to any stranger."""
    return _here(row) and row.maybe("fields.client_certificate") is None


def svc_web_cleartext(row, see) -> Judged | None:
    return _clear_text(row, see) if _shows_pages(row) else None


def svc_web_listing(row, see) -> Judged | None:
    if not _shows_pages(row):
        return None
    files = row["fields.lists_files"]
    return Judged(not files, f"lists {files} files" if files else "lists no files")


def svc_web_forgotten(row, see) -> Judged | None:
    if not _shows_pages(row):
        return None
    pages = row["fields.forgotten_pages"]
    return Judged(not pages, ", ".join(pages) or "none of the known pages")
