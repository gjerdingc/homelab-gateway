"""Replacing the internal CA from the Settings page."""

import glob
import io
import os
import re

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import app as app_module
import pki
from config import Config
from conftest import FORM, PASSWORD, FakeAPI, _name, make_ca, make_env, write_pki


def read(path):
    with open(path, "rb") as f:
        return f.read()


def upload(paths):
    return read(paths["cert"]), read(paths["key"]), read(paths["root"])


@pytest.fixture
def new_ca(tmp_path):
    return write_pki(str(tmp_path / "new"), password="other-password")


def root_only(tmp_path, constraints=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = make_ca("Own Root", key, _name("Own Root"), key, name_constraints=constraints)
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                              serialization.NoEncryption()))


# ---- checking an upload -----------------------------------------------------------

def test_intermediate_with_root(new_ca):
    cert, key, root = upload(new_ca)
    ca = pki.parse_upload(cert, key, root, "other-password", names=["traefik.gjecorp.net"])
    assert pki.cert_info(ca.cert)["subject"] == "Test Intermediate CA"
    assert pki.cert_info(ca.root)["subject"] == "Test Root CA"


def test_root_taken_from_the_end_of_a_chain(new_ca):
    cert, key, root = upload(new_ca)
    ca = pki.parse_upload(cert + root, key, b"", "other-password")
    assert ca.root.subject == x509.load_pem_x509_certificate(root).subject


def test_a_root_on_its_own(tmp_path):
    cert, key = root_only(tmp_path)
    ca = pki.parse_upload(cert, key)
    assert ca.cert == ca.root


@pytest.mark.parametrize("change, message", [
    (lambda c, k, r, p: (c, k, b"", p), "root certificate it was issued by is needed"),
    (lambda c, k, r, p: (c, k, r, None), "encrypted: enter its password"),
    (lambda c, k, r, p: (c, k, r, "wrong"), "wrong password"),
    (lambda c, k, r, p: (b"", k, r, p), "Choose the CA certificate"),
    (lambda c, k, r, p: (c, b"", r, p), "Choose the CA's private key"),
    (lambda c, k, r, p: (b"junk", k, r, p), "not a PEM certificate"),
    (lambda c, k, r, p: (c, k, c, p), "not a self-signed root"),
])
def test_bad_uploads_are_refused(new_ca, change, message):
    cert, key, root, password = change(*upload(new_ca), "other-password")
    with pytest.raises(pki.CAError, match=message):
        pki.parse_upload(cert, key, root, password)


def test_key_must_match(new_ca, pki_session):
    cert, _, root = upload(new_ca)
    with pytest.raises(pki.CAError, match="does not match"):
        pki.parse_upload(cert, read(pki_session["key"]), root, PASSWORD)


def test_ca_must_be_able_to_sign_the_manager(tmp_path):
    constraints = x509.NameConstraints(permitted_subtrees=[x509.DNSName("other.net")], excluded_subtrees=None)
    cert, key = root_only(tmp_path, constraints)
    with pytest.raises(pki.CAError, match="outside the CA's permitted name constraints"):
        pki.parse_upload(cert, key, names=["traefik.gjecorp.net"])


# ---- the Settings page ----------------------------------------------------------------

@pytest.fixture
def client(tmp_path):
    # Its own PKI: the upload overwrites it.
    env = make_env(tmp_path, write_pki(str(tmp_path / "pki")))
    flask_app = app_module.create_app(env, start_background=False)
    tm = flask_app.extensions["tm"]
    tm["manager"].api = FakeAPI()
    flask_app.config["TESTING"] = True
    c = flask_app.test_client()
    c.tm, c.env = tm, env
    return c


def token(client):
    html = client.get("/settings").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)


def post_ca(client, cert, key, root, password="", reissue=True):
    data = {"csrf_token": token(client), "ca_key_password": password,
            "ca_cert": (io.BytesIO(cert), "ca.crt"), "ca_key": (io.BytesIO(key), "ca.key"),
            "root_cert": (io.BytesIO(root), "root.crt")}
    if reissue:
        data["reissue"] = "on"
    return client.post("/settings/ca", data=data, content_type="multipart/form-data")


def test_upload_replaces_the_ca_and_reissues(client, new_ca):
    mgr = client.tm["manager"]
    mgr.startup()
    assert client.post("/apps/new", data={**FORM, "csrf_token": token(client)}).status_code == 302
    old_serial = mgr.get("grafana")["cert"]["serial"]
    old_root = read(mgr.config.root_ca_path)

    r = post_ca(client, *upload(new_ca), password="other-password")
    assert r.status_code == 302
    page = client.get("/settings").get_data(as_text=True)
    assert "The internal CA is now Test Intermediate CA" in page and "Reissued from the new CA" in page

    new_root = read(new_ca["root"])
    assert read(mgr.config.root_ca_path) == new_root != old_root
    assert client.get("/status/root_ca.crt").data == new_root
    app = mgr.get("grafana")
    assert app["cert"]["serial"] != old_serial
    assert x509.load_pem_x509_certificate(read(app["cert"]["cert_path"])).issuer == \
        x509.load_pem_x509_certificate(read(new_ca["cert"])).subject
    # Old files kept; the key is saved under CA_KEY_PASSWORD, so a restart loads it.
    assert len(glob.glob(mgr.config.ca_key_path + ".bak-*")) == 1
    assert len(glob.glob(mgr.config.root_ca_path + ".bak-*")) == 1
    assert pki.load_ca(Config(client.env))[0] is not None
    assert oct(os.stat(mgr.config.ca_key_path).st_mode & 0o777) == "0o600"


def test_upload_without_reissue_keeps_existing_certs(client, new_ca):
    mgr = client.tm["manager"]
    mgr.startup()
    client.post("/apps/new", data={**FORM, "csrf_token": token(client)})
    serial = mgr.get("grafana")["cert"]["serial"]
    post_ca(client, *upload(new_ca), password="other-password", reissue=False)
    assert mgr.get("grafana")["cert"]["serial"] == serial
    assert "keep the old CA until they are renewed" in client.get("/settings").get_data(as_text=True)
    mgr.renew_app("grafana")
    assert mgr.get("grafana")["cert"]["serial"] != serial


def test_bad_upload_changes_nothing(client, new_ca):
    mgr = client.tm["manager"]
    before = {p: read(p) for p in (mgr.config.ca_cert_path, mgr.config.ca_key_path, mgr.config.root_ca_path)}
    ca = mgr.ca
    r = post_ca(client, *upload(new_ca), password="wrong")
    assert r.status_code == 400 and "wrong password" in r.get_data(as_text=True)
    assert mgr.ca is ca
    assert {p: read(p) for p in before} == before
    assert not glob.glob(mgr.config.ca_key_path + ".bak-*")


def test_upload_fixes_a_ca_that_did_not_load(tmp_path, new_ca):
    pki_paths = write_pki(str(tmp_path / "pki"))
    env = make_env(tmp_path, pki_paths, CA_KEY_PASSWORD="")  # the key is encrypted: it can't load
    flask_app = app_module.create_app(env, start_background=False)
    flask_app.extensions["tm"]["manager"].api = FakeAPI()
    c = flask_app.test_client()
    c.tm = flask_app.extensions["tm"]
    mgr = c.tm["manager"]
    assert mgr.ca is None and "CA not loaded" in c.get("/settings").get_data(as_text=True)
    assert post_ca(c, *upload(new_ca), password="other-password").status_code == 302
    assert mgr.ca is not None and mgr.ca_error is None
    page = c.get("/settings").get_data(as_text=True)
    assert "CA not loaded" not in page
    # No CA_KEY_PASSWORD, so the key was saved unencrypted, and loads at the next start.
    assert b"ENCRYPTED" not in read(pki_paths["key"])
    assert pki.load_ca(Config(env))[0] is not None
