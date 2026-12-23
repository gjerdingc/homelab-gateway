"""Per-route iframe embedding: Block all (X-Frame-Options: DENY) or Allow same origin (SAMEORIGIN)."""

import re

import pytest
import yaml

import app as app_module
import traefik_config as tc
from conftest import FORM, FakeAPI
from test_traefik_config import APP, GOLDEN_APP, core_config

STRICT = {"stsSeconds": 31536000, "stsIncludeSubdomains": False, "stsPreload": False,
          "contentTypeNosniff": True, "frameDeny": True, "referrerPolicy": "same-origin"}


def routers(app):
    return yaml.safe_load(tc.render_app(app))["http"]["routers"]


def header_mws(router):
    return [m for m in router["middlewares"] if m.startswith("secure-headers")]


# ---- generated config ------------------------------------------------------------

def test_core_has_both_header_sets():
    mws = yaml.safe_load(tc.render_core(core_config(), None))["http"]["middlewares"]
    assert mws["secure-headers"]["headers"] == STRICT  # unchanged
    relaxed = mws["secure-headers-sameorigin"]["headers"]
    assert relaxed == {**{k: v for k, v in STRICT.items() if k != "frameDeny"},
                       "customFrameOptionsValue": "SAMEORIGIN"}
    assert "contentSecurityPolicy" not in relaxed


def test_routes_saved_before_the_setting_are_unchanged():
    assert "frame_options" not in APP
    assert tc.render_app(APP) == GOLDEN_APP
    assert tc.render_app({**APP, "frame_options": "deny"}) == GOLDEN_APP


@pytest.mark.parametrize("choice, expected", [("deny", "secure-headers@file"),
                                              ("sameorigin", "secure-headers-sameorigin@file")])
def test_every_router_gets_exactly_one_header_set(choice, expected):
    app = {**APP, "frame_options": choice, "require_sign_in": True,
           "path_rules": [{"paths": ["/api"], "access": "open"}]}
    rs = routers(app)
    assert {"grafana", "grafana-oauth2", "grafana-rule1"} <= set(rs)
    for name, r in rs.items():
        assert header_mws(r) == [expected], name
    # Everything else on the main router stays as it was.
    base = routers({**app, "frame_options": "deny"})["grafana"]["middlewares"]
    assert [m if m != expected else "secure-headers@file" for m in rs["grafana"]["middlewares"]] == base


def test_no_security_headers_means_no_frame_header():
    for choice in tc.FRAME_OPTIONS:
        assert header_mws(routers({**APP, "security_headers": False, "frame_options": choice})["grafana"]) == []


def test_unknown_stored_value_blocks_all():
    assert header_mws(routers({**APP, "frame_options": "allow-all"})["grafana"]) == ["secure-headers@file"]


# ---- the form --------------------------------------------------------------------

@pytest.fixture
def client(env):
    flask_app = app_module.create_app(env, start_background=False)
    flask_app.extensions["tm"]["manager"].api = FakeAPI()
    c = flask_app.test_client()
    c.tm = flask_app.extensions["tm"]
    c.tm["manager"].startup()
    return c


def token(client, path="/apps/new"):
    return re.search(r'name="csrf_token" value="([0-9a-f]+)"', client.get(path).get_data(as_text=True)).group(1)


def app_file(client, slug):
    with open(client.tm["manager"]._app_path(slug)) as f:
        return yaml.safe_load(f)


@pytest.mark.parametrize("extra", [{}, {"kind": "external", "slug": "kiwix", "fqdn": "kiwix.gjecorp.net",
                                         "backend_url": "http://10.70.0.51:8181"}])
def test_choice_is_saved_shown_and_reversible(client, extra):
    form = {**FORM, **extra}
    slug = form["slug"]
    assert 'name="frame_options" value="deny" checked' in client.get("/apps/new").get_data(as_text=True)
    r = client.post("/apps/new", data={**form, "frame_options": "sameorigin", "csrf_token": token(client)})
    assert r.status_code == 302
    mgr = client.tm["manager"]
    assert mgr.get(slug)["frame_options"] == "sameorigin"
    assert header_mws(app_file(client, slug)["http"]["routers"][slug]) == ["secure-headers-sameorigin@file"]
    edit = client.get(f"/apps/{slug}/edit").get_data(as_text=True)
    assert 'value="sameorigin" checked' in edit and "refused to connect" in edit
    assert "iframes: same origin" in client.get(f"/apps/{slug}").get_data(as_text=True)

    # Survives a restart: a fresh manager reads apps.yml and writes the same file.
    mgr.regenerate_all()
    assert header_mws(app_file(client, slug)["http"]["routers"][slug]) == ["secure-headers-sameorigin@file"]

    r = client.post(f"/apps/{slug}/edit", data={**form, "frame_options": "deny", "csrf_token": token(client)})
    assert r.status_code == 302 and mgr.get(slug)["frame_options"] == "deny"
    assert header_mws(app_file(client, slug)["http"]["routers"][slug]) == ["secure-headers@file"]


def test_form_without_the_field_blocks_all_and_bad_values_are_refused(client):
    client.post("/apps/new", data={**FORM, "csrf_token": token(client)})
    assert client.tm["manager"].get("grafana")["frame_options"] == "deny"
    r = client.post("/apps/new", data={**FORM, "slug": "other", "fqdn": "other.gjecorp.net",
                                       "frame_options": "allow-all", "csrf_token": token(client)})
    assert r.status_code == 400 and client.tm["manager"].get("other") is None


def test_old_route_edit_page_shows_block_all(client):
    client.post("/apps/new", data={**FORM, "csrf_token": token(client)})
    mgr = client.tm["manager"]
    data = mgr.store.load()
    for a in data["apps"]:
        a.pop("frame_options", None)  # as saved by an earlier version
    mgr.store.save(data)
    assert 'name="frame_options" value="deny" checked' in client.get("/apps/grafana/edit").get_data(as_text=True)
    mgr.regenerate_all()
    assert header_mws(app_file(client, "grafana")["http"]["routers"]["grafana"]) == ["secure-headers@file"]
