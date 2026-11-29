"""The comparison of the trusted root of the public instance of Sigstore with the values of this
repository.

    python3 scripts/trusted-root.py --report PATH

A node and a device take the proof of a release only under values that are compiled into them:
the certificates of the certificate authority of Sigstore, under which the certificate of the
proof was issued, and the key of the transparency log that recorded the proof. For the node
program those values are the files `protocol/trust/trust.json` names. A release that is built
after the certificate authority changed its certificates, or after that log stopped taking
entries or changed its key, has no proof a node in service takes. So a release that holds the
values in use and the new values is built and deployed while the proofs of new releases still
verify under the values of the nodes in service.

The script reads the trusted root that the TUF repository of Sigstore distributes and makes two
comparisons:

- every certificate authority and every transparency log of `protocol/trust/trust.json` is one
  the trusted root names, without an end of its validity;
- the transparency logs (`tlogs`) and the certificate authorities (`certificateAuthorities`) of
  the trusted root are the ones of the copy `scripts/sigstore-trusted-root.json`: a log under
  its log identifier, a certificate authority under the certificates of its chain. The copy is
  the trusted root as it was when its logs and certificate authorities were last compared with
  `protocol/trust/`, so this comparison finds a log or a certificate authority that Sigstore
  added, removed or changed since then.

The exit status:

    0  both comparisons hold
    1  a value of `protocol/trust/` is not named by the trusted root or has an end of its
       validity there, the trusted root names a log or a certificate authority the copy does
       not name, no longer names one of the copy, states another value for one (the end of its
       validity among them), or the TUF repository distributes a further trusted root under
       another name
    2  the comparison is not complete: the TUF repository could not be read, its metadata is
       past its time, the trusted root is not the file its metadata names or has another shape
       than expected, or the script stopped on an error it did not expect

The other parts of the trusted root (the certificate transparency logs, the timestamp
authorities) are not compared: no check of a proof reads them.

The script reads the metadata of the TUF repository without a check of its signatures: it
follows the versions and the hash the metadata states, and it takes metadata that is past its
time for no answer. Nothing a node or a device accepts rests on this script: each takes a proof
only under the values that are compiled into it. The script tells people about a trusted root
whose logs or certificate authorities this repository does not know.

Standard library only.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import time
import traceback
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
# The TUF repository of the public instance of Sigstore, and the target that is its trusted root.
TUF_REPOSITORY = "https://tuf-repo-cdn.sigstore.dev"
TRUSTED_ROOT_TARGET = "trusted_root.json"
# The values a verification of the node program starts from.
TRUST = REPOSITORY_ROOT / "protocol" / "trust"
TRUST_NAME = "protocol/trust/trust.json"
# The copy of the trusted root this repository holds.
TRUSTED_ROOT_COPY = REPOSITORY_ROOT / "scripts" / "sigstore-trusted-root.json"
TRUSTED_ROOT_COPY_NAME = "scripts/sigstore-trusted-root.json"
TITLE = "# Trusted root of Sigstore: transparency logs and certificate authorities"
TIMEOUT_SECONDS = 60
# A request that failed for a reason that can pass (a gateway error, a timeout) is sent again:
# this many attempts in all, with these pauses between them.
READ_ATTEMPTS = 4
RETRY_PAUSES_SECONDS = (2, 5, 15)

EXIT_KNOWN_ROOT = 0
EXIT_OTHER_ROOT = 1
EXIT_INCOMPLETE = 2


def http_get(url: str) -> bytes:
    """One request, sent again after a failure that can pass. A 404 is an answer, not a failure
    that can pass: it is raised at once."""
    for attempt in range(READ_ATTEMPTS):
        try:
            request = urllib.request.Request(url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            if error.code == 404 or attempt == READ_ATTEMPTS - 1:
                raise
        except (urllib.error.URLError, OSError):
            if attempt == READ_ATTEMPTS - 1:
                raise
        time.sleep(RETRY_PAUSES_SECONDS[min(attempt, len(RETRY_PAUSES_SECONDS) - 1)])
    raise AssertionError("unreachable")


@dataclass
class Distributed:
    """The trusted root the TUF repository distributes: its bytes, the versions of the metadata
    that name it (`timestamp`, `snapshot`, `targets`), and the other targets of the repository
    whose name says that they are a trusted root."""

    content: bytes
    versions: dict[str, int]
    other_targets: list[str]


def _signed(role: str, document: bytes, now: datetime, version: int | None = None) -> dict:
    """The `signed` part of the metadata of `role`. Raises ValueError when the document has
    another shape, is the metadata of another role or of another version than the one that was
    asked for, or is past its time: metadata that is past its time says nothing about what the
    repository distributes now."""
    metadata = json.loads(document)
    signed = metadata.get("signed") if isinstance(metadata, dict) else None
    if not isinstance(signed, dict) or signed.get("_type") != role:
        raise ValueError(f"the {role} metadata of the TUF repository has another shape than expected")
    if version is not None and signed.get("version") != version:
        raise ValueError(f"the {role} metadata of the TUF repository is not version {version}")
    try:
        expires = datetime.strptime(signed["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"the {role} metadata of the TUF repository states no end of its time") from error
    if now >= expires:
        raise ValueError(f"the {role} metadata of the TUF repository is past its time ({signed['expires']})")
    return signed


def _named_version(signed: dict, name: str) -> int:
    """The version of the metadata file `name` that `signed` names."""
    meta = signed.get("meta")
    version = meta.get(name, {}).get("version") if isinstance(meta, dict) else None
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ValueError(f"the {signed.get('_type')} metadata of the TUF repository names no version of {name}")
    return version


def distributed_trusted_root(now: datetime) -> Distributed:
    """Reads the trusted root the TUF repository distributes at `now`: the timestamp names the
    version of the snapshot, the snapshot the version of the targets, and the targets the hash
    and the length of the trusted root, which the repository serves under that hash. No
    signature of the metadata is checked. Raises ValueError when the metadata is not what this
    chain expects or the trusted root is not the file the metadata names, and the error of a
    request that failed."""
    timestamp = _signed("timestamp", http_get(f"{TUF_REPOSITORY}/timestamp.json"), now)
    snapshot_version = _named_version(timestamp, "snapshot.json")
    snapshot = _signed(
        "snapshot", http_get(f"{TUF_REPOSITORY}/{snapshot_version}.snapshot.json"), now, snapshot_version
    )
    targets_version = _named_version(snapshot, "targets.json")
    targets = _signed(
        "targets", http_get(f"{TUF_REPOSITORY}/{targets_version}.targets.json"), now, targets_version
    )
    listed = targets.get("targets")
    target = listed.get(TRUSTED_ROOT_TARGET) if isinstance(listed, dict) else None
    hashes = target.get("hashes") if isinstance(target, dict) else None
    digest = hashes.get("sha256") if isinstance(hashes, dict) else None
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError(f"the targets metadata of the TUF repository names no {TRUSTED_ROOT_TARGET}")
    content = http_get(f"{TUF_REPOSITORY}/targets/{digest}.{TRUSTED_ROOT_TARGET}")
    if hashlib.sha256(content).hexdigest() != digest or len(content) != target.get("length"):
        raise ValueError("the trusted root of the TUF repository is not the file its metadata names")
    others = sorted(name for name in listed if name != TRUSTED_ROOT_TARGET and "trusted_root" in name)
    versions = {"timestamp": timestamp.get("version"), "snapshot": snapshot_version, "targets": targets_version}
    return Distributed(content=content, versions=versions, other_targets=others)


def transparency_logs(root: bytes, name: str) -> dict[str, dict]:
    """The transparency logs a trusted root names (`tlogs`), by log identifier: the lower-case
    hexadecimal of `logId.keyId`. Raises ValueError, with `name` for the trusted root, when it
    has another shape than expected or names one log identifier twice."""
    try:
        logs = json.loads(root)["tlogs"]
        if not isinstance(logs, list):
            raise TypeError("`tlogs` is not a list")
        by_identifier: dict[str, dict] = {}
        for log in logs:
            identifier = base64.b64decode(log["logId"]["keyId"], validate=True).hex()
            if not identifier or identifier in by_identifier or not isinstance(log["baseUrl"], str):
                raise ValueError(f"the log {identifier or 'without an identifier'}")
            by_identifier[identifier] = log
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"{name} has another shape than expected ({type(error).__name__}: {error})") from error
    return by_identifier


def certificate_authorities(root: bytes, name: str) -> dict[str, dict]:
    """The certificate authorities a trusted root names (`certificateAuthorities`), by their
    certificate chain: the lower-case hexadecimal SHA-256 of the DER of every certificate of
    `certChain.certificates`, in the order of the trusted root, joined by one space. Raises
    ValueError, with `name` for the trusted root, when it has another shape than expected or
    names one chain twice."""
    try:
        authorities = json.loads(root)["certificateAuthorities"]
        if not isinstance(authorities, list):
            raise TypeError("`certificateAuthorities` is not a list")
        by_chain: dict[str, dict] = {}
        for authority in authorities:
            certificates = authority["certChain"]["certificates"]
            if not isinstance(certificates, list) or not certificates:
                raise ValueError("a certificate authority without a certificate")
            digests: list[str] = []
            for certificate in certificates:
                der = base64.b64decode(certificate["rawBytes"], validate=True)
                if not der:
                    raise ValueError("a certificate without bytes")
                digests.append(hashlib.sha256(der).hexdigest())
            chain = " ".join(digests)
            if chain in by_chain or not isinstance(authority["uri"], str):
                raise ValueError(f"the certificate authority of the certificates {chain}")
            by_chain[chain] = authority
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"{name} has another shape than expected ({type(error).__name__}: {error})") from error
    return by_chain


def _validity_of_log(log: dict) -> dict | None:
    """The validity of the key of a log (`publicKey.validFor`), when the trusted root states it."""
    key = log.get("publicKey")
    valid_for = key.get("validFor") if isinstance(key, dict) else None
    return valid_for if isinstance(valid_for, dict) else None


def _validity_of_authority(authority: dict) -> dict | None:
    """The validity of a certificate authority (`validFor`), when the trusted root states it."""
    valid_for = authority.get("validFor")
    return valid_for if isinstance(valid_for, dict) else None


def _end(valid_for: dict | None) -> str | None:
    """The end of a validity, when it is stated."""
    return valid_for.get("end") if valid_for is not None else None


@dataclass
class Difference:
    """One difference between a transparency log or a certificate authority of the trusted root
    that is distributed and a value of this repository. `address` is the address the trusted
    root states for it, or the file of this repository. `identifier` is the log identifier of a
    log, and the certificates of the chain of a certificate authority."""

    address: str
    identifier: str
    difference: str


def _differences(
    distributed: dict[str, dict],
    known: dict[str, dict],
    *,
    noun: str,
    address: str,
    validity: Callable[[dict], dict | None],
) -> list[Difference]:
    """What the items of one part of the distributed trusted root state otherwise than those of
    the copy, in the order of their identifiers: an item the copy does not name, an item of the
    copy that the trusted root no longer names, an end of the validity that the copy does not
    state (or states otherwise), and every other value of an item that differs. `noun` names an
    item in the texts, `address` is the key of its address, and `validity` gives the object that
    holds the end of its validity."""

    def without_end(item: dict) -> dict:
        copy = json.loads(json.dumps(item))
        valid_for = validity(copy)
        if valid_for is not None:
            valid_for.pop("end", None)
        return copy

    differences: list[Difference] = []
    for identifier in sorted(distributed.keys() | known.keys()):
        theirs, ours = distributed.get(identifier), known.get(identifier)
        texts: list[str] = []
        if ours is None:
            stated = _end(validity(theirs))
            texts.append(
                f"the copy does not name this {noun}" + (f" (the end of its validity: `{stated}`)" if stated else "")
            )
        elif theirs is None:
            texts.append(f"the trusted root no longer names this {noun}")
        else:
            if _end(validity(theirs)) != _end(validity(ours)):
                texts.append(
                    f"the end of its validity is `{_end(validity(theirs)) or 'not stated'}`"
                    f" (the copy: `{_end(validity(ours)) or 'not stated'}`)"
                )
            if without_end(theirs) != without_end(ours):
                texts.append(f"another value than in the copy: `{json.dumps(theirs, sort_keys=True)}`")
        stated_address = (theirs or ours)[address]
        differences += [Difference(address=stated_address, identifier=identifier, difference=text) for text in texts]
    return differences


def log_differences(distributed: dict[str, dict], known: dict[str, dict]) -> list[Difference]:
    """What the transparency logs of the distributed trusted root state otherwise than those of
    the copy, in the order of the log identifiers."""
    return _differences(distributed, known, noun="log", address="baseUrl", validity=_validity_of_log)


def authority_differences(distributed: dict[str, dict], known: dict[str, dict]) -> list[Difference]:
    """What the certificate authorities of the distributed trusted root state otherwise than
    those of the copy, in the order of the certificates of their chains. A certificate authority
    whose chain holds another certificate is another certificate authority: the one of the copy
    is no longer named, and the copy does not name the new one."""
    return _differences(
        distributed, known, noun="certificate authority", address="uri", validity=_validity_of_authority
    )


def _pem_der(path: Path) -> bytes:
    """The bytes of the one PEM block of a file."""
    lines = [line.strip() for line in path.read_text().splitlines()]
    body = [line for line in lines if line and not line.startswith("-----")]
    der = base64.b64decode("".join(body), validate=True)
    if not der:
        raise ValueError(f"{path.name} holds no PEM block")
    return der


def trust_differences(logs: dict[str, dict], authorities: dict[str, dict]) -> list[Difference]:
    """The certificate authorities and the transparency logs of `protocol/trust/trust.json`
    that the distributed trusted root does not name, or names with an end of their validity. A
    certificate authority is the one of the trusted root whose chain is the intermediate
    certificate and the root certificate of the file, and a log the one whose key is the key of
    the file."""
    trust = json.loads((TRUST / "trust.json").read_text())
    differences: list[Difference] = []
    for authority in trust["certificate_authorities"]:
        digests = {
            hashlib.sha256(_pem_der(TRUST / authority["root"])).hexdigest(),
            hashlib.sha256(_pem_der(TRUST / authority["intermediate"])).hexdigest(),
        }
        files = f"protocol/trust/{authority['root']} and protocol/trust/{authority['intermediate']}"
        named = [chain for chain in authorities if set(chain.split(" ")) == digests]
        if not named:
            differences.append(
                Difference(files, " ".join(sorted(digests)), "the trusted root does not name this certificate authority")
            )
        for chain in named:
            stated = _end(_validity_of_authority(authorities[chain]))
            if stated:
                differences.append(Difference(files, chain, f"the trusted root states the end of its validity: `{stated}`"))
    for name in trust["transparency_logs"]:
        key = _pem_der(TRUST / name)
        identifier = hashlib.sha256(key).hexdigest()
        file = f"protocol/trust/{name}"
        log = logs.get(identifier)
        stated_key = log.get("publicKey") if log is not None else None
        raw = stated_key.get("rawBytes") if isinstance(stated_key, dict) else None
        if log is None or not isinstance(raw, str) or base64.b64decode(raw, validate=True) != key:
            differences.append(Difference(file, identifier, "the trusted root does not name the log of this key"))
            continue
        stated = _end(_validity_of_log(log))
        if stated:
            differences.append(Difference(file, identifier, f"the trusted root states the end of its validity: `{stated}`"))
    return differences


def render(
    distributed: Distributed,
    known: bytes,
    trust: list[Difference],
    logs: list[Difference],
    authorities: list[Difference],
) -> list[str]:
    versions = distributed.versions
    report = [
        TITLE,
        "",
        f"Read from the TUF repository {TUF_REPOSITORY}: the target `{TRUSTED_ROOT_TARGET}`"
        f" (SHA-256 `{hashlib.sha256(distributed.content).hexdigest()}`) of the targets metadata of"
        f" version {versions['targets']} (snapshot {versions['snapshot']}, timestamp {versions['timestamp']})."
        " The signatures of the metadata were not checked.",
        "",
        f"Compared with the values of `{TRUST_NAME}` and with the copy `{TRUSTED_ROOT_COPY_NAME}`"
        f" (SHA-256 `{hashlib.sha256(known).hexdigest()}`).",
        "",
    ]
    if not trust and not logs and not authorities and not distributed.other_targets:
        report.append(
            f"The trusted root names every certificate authority and every transparency log of `{TRUST_NAME}`"
            " without an end of its validity, and its transparency logs and certificate authorities are"
            " the ones of the copy."
        )
        return report
    report += ["## What differs", ""]
    if trust:
        report += [
            f"| Value of `{TRUST_NAME}` | Log identifier, or certificates (SHA-256 of the DER) | Difference |",
            "| --- | --- | --- |",
        ]
        report += [
            f"| {item.address} | {' '.join(f'`{part}`' for part in item.identifier.split(' '))} | {item.difference} |"
            for item in trust
        ]
        report.append("")
    if logs:
        report += ["| Log | Log identifier | Difference |", "| --- | --- | --- |"]
        report += [f"| {item.address} | `{item.identifier}` | {item.difference} |" for item in logs]
        report.append("")
    if authorities:
        report += [
            "| Certificate authority | Certificates of its chain (SHA-256 of the DER) | Difference |",
            "| --- | --- | --- |",
        ]
        report += [
            f"| {item.address} | {' '.join(f'`{digest}`' for digest in item.identifier.split(' '))} | {item.difference} |"
            for item in authorities
        ]
        report.append("")
    if distributed.other_targets:
        report += [
            f"- the TUF repository distributes a further trusted root under the name `{name}`"
            for name in distributed.other_targets
        ]
        report.append("")
    report += [
        "## What follows",
        "",
        "A node and a device take the proof of a release only under values that are compiled into"
        f" them. For the node program they are the files `{TRUST_NAME}` names. A release that is built"
        " after the certificate authority of Sigstore changed its certificates, or after the"
        " transparency log stopped taking entries or changed its key, has no proof a node in service"
        " takes. So a node release and a program release that hold the values in use and the new"
        " values are built and deployed while the proofs of new releases still verify under the"
        f" values of the nodes in service. When `{TRUST_NAME}` holds what the trusted root now names,"
        f" or needs no change, replace `{TRUSTED_ROOT_COPY_NAME}` with the trusted root that was read.",
    ]
    return report


def compare(report_path: str) -> int:
    """Makes the two comparisons and writes the report."""
    heading = [TITLE, ""]
    try:
        distributed = distributed_trusted_root(datetime.now(timezone.utc))
        name = "the trusted root of the TUF repository"
        logs = transparency_logs(distributed.content, name)
        authorities = certificate_authorities(distributed.content, name)
    except (urllib.error.URLError, OSError, ValueError) as error:
        report = heading + [f"The trusted root could not be read from the TUF repository {TUF_REPOSITORY}: {error}"]
        Path(report_path).write_text("\n".join(report) + "\n")
        print("\n".join(report))
        return EXIT_INCOMPLETE
    known = TRUSTED_ROOT_COPY.read_bytes()
    copy = f"`{TRUSTED_ROOT_COPY_NAME}`"
    other_trust = trust_differences(logs, authorities)
    other_logs = log_differences(logs, transparency_logs(known, copy))
    other_authorities = authority_differences(authorities, certificate_authorities(known, copy))
    report = render(distributed, known, other_trust, other_logs, other_authorities)
    Path(report_path).write_text("\n".join(report) + "\n")
    print("\n".join(report))
    differs = other_trust or other_logs or other_authorities or distributed.other_targets
    return EXIT_OTHER_ROOT if differs else EXIT_KNOWN_ROOT


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Compares the transparency logs and the certificate authorities of the trusted"
        " root of Sigstore with the values of this repository."
    )
    parser.add_argument("--report", required=True, help="the Markdown report to write")
    arguments = parser.parse_args(argv)
    return compare(arguments.report)


def run(argv: list[str]) -> int:
    """`main`, with a failure that is not a result of the comparison reported as an incomplete
    comparison. The exit status 1 means one thing only, a trusted root whose logs or certificate
    authorities are not the ones of this repository: a run that stopped on an error it did not
    expect (an answer or a file of another shape) must not end with that status, which is also
    the status of an uncaught Python error."""
    try:
        return main(argv)
    except Exception as error:  # noqa: BLE001 - every unexpected failure is an incomplete run
        report = [TITLE, "", f"The comparison stopped before it finished: {type(error).__name__}: {error}"]
        print("\n".join(report))
        traceback.print_exc()
        if "--report" in argv[:-1]:
            Path(argv[argv.index("--report") + 1]).write_text("\n".join(report) + "\n")
        return EXIT_INCOMPLETE


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
