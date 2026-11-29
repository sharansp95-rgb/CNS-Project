# ruff: noqa: F811  (the `world` fixture is imported from test_attachments)
"""Document attachments (sub-phase 1): allowlist, descriptor validation, content sniffing,
receiver-side re-check, API limits/config/quota, desktop placeholder and allowlist parity."""

import base64
import contextlib
import io
import json
import os
import zipfile
from pathlib import Path

import pytest
from test_attachment_tools import SMALL, Socket, run
from test_attachments import MIB, full_flow, init, world  # noqa: F401  (fixture re-export)

from client.client import SecureChatClient
from client.evidence import build_evidence
from crypto_engine import attachment_tools as at
from crypto_engine.attachment_tools import (
    PLACEHOLDER,
    PREFIX,
    AttachmentError,
    display_text,
    encode_descriptor,
    encrypt_file,
    parse_descriptor,
    sniff_document,
    verify_document_plaintext,
)
from crypto_engine.signatures import generate_keypair, serialize_public_key

KINDS_JSON = Path(__file__).parents[1] / "crypto_engine/attachment_kinds.json"
WEB_KINDS_JSON = KINDS_JSON.parents[1] / "web/frontend/src/attachments/attachment_kinds.json"
PARITY_FIXTURES = json.loads(
    (Path(__file__).parent / "fixtures/document_attachments.json").read_text()
)
DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
PPTX = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
MAIN = {
    "word/document.xml": "wordprocessingml.document.main+xml",
    "ppt/presentation.xml": "presentationml.presentation.main+xml",
    "xl/workbook.xml": "spreadsheetml.sheet.main+xml",
}


def ooxml(part, ctype=None, extra=(), content_types=None):
    ctype = ctype or "application/vnd.openxmlformats-officedocument." + MAIN[part]
    types = content_types or (
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/'
        'package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/>'
        f'<Override PartName="/{part}" ContentType="{ctype}"/></Types>'
    )
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", types)
        z.writestr(part, "<x/>")
        for name in extra:
            z.writestr(name, b"\x00")
    return out.getvalue()


PDF = b"%PDF-1.7\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
FILES = {  # name -> (bytes, mime)
    "report.pdf": (PDF, "application/pdf"),
    "letter.docx": (ooxml("word/document.xml"), DOCX),
    "deck.pptx": (ooxml("ppt/presentation.xml"), PPTX),
    "sheet.xlsx": (ooxml("xl/workbook.xml"), XLSX),
    "notes.txt": ("héllo wörld\n".encode(), "text/plain"),
    "data.csv": (b"a,b\n1,2\n", "text/csv"),
}
OLE = bytes.fromhex("d0cf11e0a1b11ae1") + b"\x00" * 600


def descriptor(name, data, mime, **over):
    _, s = encrypt_file(data, chunk=SMALL)
    d = dict(v=1, **s, name=name, mime=mime, kind="document", thumb=None)
    d.update(over)
    return d


# ---------------------------------------------------------------- the shared allowlist


def test_allowlist_json_is_the_source_of_truth_and_matches_the_module():
    assert KINDS_JSON.read_bytes() == WEB_KINDS_JSON.read_bytes()
    raw = {k: v for k, v in json.loads(KINDS_JSON.read_text()).items() if not k.startswith("_")}
    assert list(raw) == ["image", "video", "document"] == list(at.KINDS)
    assert set(raw["document"]["mimes"]) == {
        "application/pdf",
        DOCX,
        PPTX,
        XLSX,
        "text/plain",
        "text/csv",
    }
    assert raw["document"]["thumbnail"] is False and raw["image"]["thumbnail"] is True
    assert raw["document"]["max_bytes_env"] == "ATTACHMENT_DOCUMENT_MAX_BYTES"
    assert raw["document"]["default_max_bytes"] == 25 * MIB
    for kind, spec in raw.items():  # Python module == JSON, nothing hard-coded elsewhere
        assert {m: list(e) for m, e in at.MIME_BY_KIND[kind].items()} == spec["mimes"]
        assert at.SIZE_ENV[kind] == spec["max_bytes_env"]
        assert at.DEFAULT_MAX_BYTES[kind] == spec["default_max_bytes"]
        assert all(m for m in spec["mimes"]) and all(spec["mimes"].values())
    # Unchanged from the pre-document release: no mime moved between kinds.
    assert set(at.MIME_BY_KIND["image"]) == {"image/jpeg", "image/png", "image/webp", "image/gif"}
    assert set(at.MIME_BY_KIND["video"]) == {"video/mp4", "video/webm", "video/quicktime"}


@pytest.mark.parametrize("case", PARITY_FIXTURES, ids=lambda case: case["name"])
def test_shared_document_sniffing_fixtures(case):
    data = base64.b64decode(case["bytes"])
    desc = {"kind": "document", "name": case["name"], "mime": case["mime"]}
    if case["code"] is None:
        verify_document_plaintext(data, desc)
    else:
        with pytest.raises(AttachmentError) as exc:
            verify_document_plaintext(data, desc)
        assert exc.value.code == case["code"]


# ---------------------------------------------------------------- descriptor accept / reject


@pytest.mark.parametrize("name", sorted(FILES))
def test_descriptor_accepts_every_allowed_document_type(name):
    data, mime = FILES[name]
    d = descriptor(name, data, mime)
    assert parse_descriptor(encode_descriptor(d)) == d
    assert sniff_document(data, name) == mime  # the sniffer agrees with the descriptor


def test_descriptor_rejects_forbidden_and_inconsistent_documents():
    ok_bytes, ok_mime = FILES["report.pdf"]
    good = descriptor("report.pdf", ok_bytes, ok_mime)
    assert parse_descriptor(encode_descriptor(good))
    bad = {
        "docm": dict(name="m.docm", mime="application/vnd.ms-word.document.macroEnabled.12"),
        "pptm": dict(
            name="m.pptm", mime="application/vnd.ms-powerpoint.presentation.macroEnabled.12"
        ),
        "xlsm": dict(name="m.xlsm", mime="application/vnd.ms-excel.sheet.macroEnabled.12"),
        "legacy doc": dict(name="old.doc", mime="application/msword"),
        "legacy xls": dict(name="old.xls", mime="application/vnd.ms-excel"),
        "legacy ppt": dict(name="old.ppt", mime="application/vnd.ms-powerpoint"),
        "html": dict(name="p.html", mime="text/html"),
        "svg": dict(name="p.svg", mime="image/svg+xml"),
        "exe": dict(name="p.exe", mime="application/x-msdownload"),
        "zip": dict(name="p.zip", mime="application/zip"),
        "script": dict(name="p.js", mime="text/javascript"),
        "octet-stream": dict(name="p.bin", mime="application/octet-stream"),
        "thumbnail on a document": dict(thumb="AAAA"),
        "empty thumbnail string": dict(thumb=""),
        "kind/mime mismatch (image mime as document)": dict(mime="image/png", name="a.png"),
        "kind/mime mismatch (pdf mime as image)": dict(kind="image"),
        "kind/mime mismatch (pdf mime as video)": dict(kind="video"),
        "unknown kind": dict(kind="archive"),
        "pdf mime with exe extension": dict(name="invoice.exe"),
        "pdf mime with no extension": dict(name="invoice"),
        "pdf mime, name is just an extension": dict(name=".pdf"),
        "docx extension on a pdf mime": dict(name="invoice.docx"),
        "csv extension on a txt mime": dict(mime="text/plain", name="x.csv"),
    }
    for label, patch in bad.items():
        assert parse_descriptor(PREFIX + json.dumps({**good, **patch})) is None, label
    assert (
        parse_descriptor(encode_descriptor({k: v for k, v in good.items() if k != "thumb"})) is None
    )
    # An image mime may not be declared with kind "document" or the reverse (rule: kind -> mime).
    png = descriptor("a.png", b"x" * 100, "image/png", kind="image", thumb=None)
    assert parse_descriptor(encode_descriptor(png))
    assert parse_descriptor(PREFIX + json.dumps({**png, "kind": "document"})) is None


# ---------------------------------------------------------------- content sniffing


def refused(data, code, name=None):
    with pytest.raises(AttachmentError) as e:
        sniff_document(data, name)
    assert e.value.code == code, e.value
    return e.value


def test_sniffer_refuses_macros_ole_html_svg_executables_and_garbage():
    macro_types = (
        '<Types xmlns="x"><Override PartName="/word/document.xml" ContentType="application/'
        'vnd.ms-word.document.macroEnabled.main+xml"/></Types>'
    )
    refused(ooxml("word/document.xml", content_types=macro_types), "macros")  # .docm
    refused(
        ooxml(
            "ppt/presentation.xml",
            ctype="application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml",
        ),
        "macros",
    )
    refused(
        ooxml("xl/workbook.xml", ctype="application/vnd.ms-excel.sheet.macroEnabled.main+xml"),
        "macros",
    )
    refused(ooxml("word/document.xml", extra=["word/vbaProject.bin"]), "macros")  # renamed .docm
    refused(ooxml("xl/workbook.xml", extra=["xl/VBAProject.BIN"]), "macros")
    assert "Legacy" in str(refused(OLE, "legacy_office"))
    refused(b"<!doctype html><html><script>1</script></html>\x00", "document_invalid")
    refused(b"MZ\x90\x00" + b"\x00" * 100, "document_invalid")
    refused(b"\x7fELF" + b"\x01" * 100, "document_invalid")
    refused(b"\xff\xfe\x00\x01 not utf8 \x80\x81", "document_invalid")
    refused(b"text with a\x00NUL byte", "document_invalid")
    refused(b"PK\x03\x04 truncated", "document_invalid")
    plain_zip = io.BytesIO()
    with zipfile.ZipFile(plain_zip, "w") as z:
        z.writestr("hello.txt", "hi")
    refused(plain_zip.getvalue(), "document_invalid")  # a ZIP archive is not a document
    refused(ooxml("word/document.xml", content_types="<Types/>"), "document_invalid")
    # Main part declared but the part is missing from the archive.
    no_part = io.BytesIO()
    with zipfile.ZipFile(no_part, "w") as z:
        z.writestr(
            "[Content_Types].xml",
            '<Types><Override PartName="/word/document.xml" ContentType="application/'
            'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        )
    refused(no_part.getvalue(), "document_invalid")
    # Template main parts (.dotx) are not a plain document.
    refused(
        ooxml(
            "word/document.xml",
            ctype="application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
        ),
        "document_invalid",
    )


def test_sniffer_inflate_cap_stops_a_zip_bomb_in_the_content_types_entry():
    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", b"<Types>" + b" " * (2 * 1024 * 1024) + b"</Types>")
    data = bomb.getvalue()
    assert len(data) < 1024 * 1024
    assert "zip bomb" in str(refused(data, "document_invalid"))


@pytest.mark.parametrize(
    ("limit", "value"),
    [
        ("entries", 1),
        ("total_uncompressed_bytes", 8),
        ("entry_uncompressed_bytes", 8),
        ("manifest_uncompressed_bytes", 8),
        ("entry_expansion_ratio", 1),
    ],
)
def test_office_zip_rejects_each_exceeded_limit(monkeypatch, limit, value):
    data, _ = FILES["letter.docx"]
    assert sniff_document(data, "letter.docx") == DOCX
    monkeypatch.setitem(at.KINDS["document"]["office_zip_limits"], limit, value)
    assert "zip bomb limits exceeded" in str(refused(data, "document_invalid", "letter.docx"))


def test_text_and_csv_discriminated_by_extension_only():
    body = b"a,b\n1,2\n"
    assert sniff_document(body, "x.csv") == "text/csv"
    assert sniff_document(body, "X.CSV") == "text/csv"
    assert sniff_document(body, "x.txt") == "text/plain"
    assert sniff_document(body) == "text/plain"
    assert sniff_document("ünïcödé ✓".encode(), "u.txt") == "text/plain"


# ---------------------------------------------------------------- receiver-side re-check


def test_receiver_refuses_content_that_does_not_match_the_declared_mime():
    """A malicious sender signs any descriptor and matching hashes: the decrypted bytes decide."""
    for name, (data, mime) in FILES.items():
        d = descriptor(name, data, mime)
        verify_document_plaintext(data, d)  # honest document passes
    pdf, pdf_mime = FILES["report.pdf"]
    docx, docx_mime = FILES["letter.docx"]
    disguised = {
        "docx bytes declared as pdf": (docx, descriptor("a.pdf", docx, pdf_mime)),
        "pdf bytes declared as docx": (pdf, descriptor("a.docx", pdf, docx_mime)),
        "html declared as pdf": (
            b"<html>x</html>",
            descriptor("a.pdf", b"<html>x</html>", pdf_mime),
        ),
        "text declared as pdf": (b"just text", descriptor("a.pdf", b"just text", pdf_mime)),
        "exe declared as txt": (b"MZ\x90\x00", descriptor("a.txt", b"MZ\x90\x00", "text/plain")),
        "OLE declared as docx": (OLE, descriptor("a.docx", OLE, docx_mime)),
        "docm declared as docx": (
            ooxml("word/document.xml", extra=["word/vbaProject.bin"]),
            descriptor("a.docx", docx, docx_mime),
        ),
        "csv name but txt mime": (b"a,b\n", descriptor("a.csv", b"a,b\n", "text/plain")),
    }
    for label, (plain, d) in disguised.items():
        with pytest.raises(AttachmentError) as e:
            verify_document_plaintext(plain, d)
        assert e.value.code in (
            "content_mismatch",
            "document_invalid",
            "legacy_office",
            "macros",
        ), label
    with pytest.raises(AttachmentError) as e:
        verify_document_plaintext(docx, descriptor("a.pdf", docx, pdf_mime))
    assert e.value.code == "content_mismatch"
    # Images and videos are out of scope for this gate.
    verify_document_plaintext(b"anything", dict(kind="image", mime="image/png"))


# ---------------------------------------------------------------- desktop placeholder


def test_desktop_placeholder_for_a_document_message_is_unchanged():
    data, mime = FILES["report.pdf"]
    d = descriptor("secret-plan.pdf", data, mime)
    message = encode_descriptor(d)
    assert display_text(message) == PLACEHOLDER == "[attachment — open in web client]"
    assert d["key"] not in display_text(message) and "secret-plan" not in display_text(message)


# ---------------------------------------------------------------- API: limit, config, quota


def test_api_config_reports_the_document_limit_and_default(world):
    cfg = world.client.get("/api/attachments/config", headers=world.alice).json()
    assert cfg["document_max"] == 25 * MIB
    assert (cfg["image_max"], cfg["video_max"]) == (10 * MIB, 50 * MIB)


def test_api_document_env_override(monkeypatch):
    from web.attachments_api import AttachmentConfig

    monkeypatch.setenv("ATTACHMENT_DOCUMENT_MAX_BYTES", str(3 * MIB))
    assert AttachmentConfig().public()["document_max"] == 3 * MIB
    monkeypatch.setenv("ATTACHMENT_DOCUMENT_MAX_BYTES", "0")
    with pytest.raises(ValueError):
        AttachmentConfig()


def test_api_document_limit_roundtrip_and_validation(world):
    data = os.urandom(64)
    body, r = init(world, world.alice, data, kind="document")
    assert r.status_code == 200, r.text
    just_ok = 25 * MIB + (25 * MIB // MIB + 1) * 28
    _, r = init(world, world.alice, data, kind="document", ciphertext_size=just_ok)
    assert r.status_code == 200
    _, r = init(world, world.alice, data, kind="document", ciphertext_size=just_ok + 1)
    assert (
        r.status_code == 413 and "25 MiB" in r.json()["detail"] and "Document" in r.json()["detail"]
    )
    # Documents are subject to the same size gate as nothing else: image stays at 10 MiB.
    _, r = init(world, world.alice, data, kind="image", ciphertext_size=11 * MIB)
    assert r.status_code == 413
    _, r = init(world, world.alice, data, kind="documents")
    assert r.status_code == 400
    _, r = init(world, world.alice, data, kind="DOCUMENT")
    assert r.status_code == 400


def test_api_document_full_flow_and_stored_ciphertext_only(world):
    data, mime = FILES["letter.docx"]
    ct, _ = encrypt_file(data, chunk=SMALL)
    import hashlib

    body, r = init(world, world.alice, ct, kind="document")
    assert r.status_code == 200
    up = r.json()["upload"]
    assert world.client.put(up["url"], content=ct, headers=up["headers"]).status_code == 200
    assert (
        world.client.post(
            f"/api/attachments/{body['id']}/finalize", headers=world.alice
        ).status_code
        == 200
    )
    dl = world.client.get(f"/api/attachments/{body['id']}/download", headers=world.bob).json()
    assert world.client.get(dl["url"]).content == ct
    assert dl["ciphertext_sha256"] == hashlib.sha256(ct).hexdigest()
    assert b"word/document.xml" not in b"".join(world.storage.read(k) for k in world.storage.keys())


def test_api_documents_count_in_the_existing_per_user_quota(world):
    world.app.state.attachments.config.user_quota = 1000
    for _ in range(2):
        _, r = init(world, world.alice, b"x" * 400, kind="document")
        assert r.status_code == 200
    _, r = init(world, world.alice, b"x" * 400, kind="image")  # shared with images
    assert r.status_code == 413 and "quota" in r.json()["detail"]
    _, r = init(world, world.alice, b"x" * 400, kind="document")
    assert r.status_code == 413
    _, r = init(world, world.bob, b"x" * 400, kind="document", recipient="alice")  # per uploader
    assert r.status_code == 200


@pytest.mark.parametrize("encrypted", [False, True], ids=["plaintext", "ciphertext"])
def test_verify_cli_refuses_a_signed_mislabelled_document(tmp_path, encrypted):
    alice = SecureChatClient(Socket(), "alice", "bob")
    bob = SecureChatClient(Socket(), "bob", "alice")
    alice.rsa_private_key, bob.peer_public_key = generate_keypair()
    bob.rsa_private_key, alice.peer_public_key = generate_keypair()
    alice.peer_public_key_pem = serialize_public_key(alice.peer_public_key).decode()
    bob.peer_public_key_pem = serialize_public_key(bob.peer_public_key).decode()
    invalid = next(case for case in PARITY_FIXTURES if case["name"] == "mislabelled_document.pdf")
    disguised = base64.b64decode(invalid["bytes"])
    stored = []
    with contextlib.redirect_stdout(io.StringIO()):
        alice.initiate_handshake()
        bob._handle_handshake_init(alice.sock.sent[-1])
        alice._handle_handshake_response(bob.sock.sent[-1])
        for data in (PDF, disguised):
            ciphertext, secrets = encrypt_file(data)
            desc = dict(
                secrets, v=1, kind="document", name="report.pdf", mime="application/pdf", thumb=None
            )
            alice.send_message(encode_descriptor(desc))
            bob._handle_chat(alice.sock.sent[-1])
            stored.append(ciphertext if encrypted else data)

    evidence = tmp_path / "evidence.json"
    evidence.write_text(json.dumps(build_evidence(bob, now=1800000000, format_version=2)))
    good = tmp_path / "good"
    invalid_file = tmp_path / "invalid"
    good.write_bytes(stored[0])
    invalid_file.write_bytes(stored[1])
    accepted = run(evidence, "--check-file", good)
    refused = run(evidence, "--check-file", invalid_file)
    assert accepted.returncode == 0, accepted.stdout
    assert refused.returncode == 1, refused.stdout
    assert "document for message #2 rejected" in refused.stdout
