"""Tests for requests whose response goes to an external response_uri."""

# ruff: noqa: F811 (pytest fixtures imported from the sibling test file)

import base64
import json
from unittest.mock import AsyncMock, MagicMock

import pytest
from acapy_agent.storage.error import StorageNotFoundError
from aiohttp import web

from oid4vc import x509_identity as xid
from oid4vc.config import oid4vp_response_uri
from oid4vc.models.dcql_query import DCQLQuery
from oid4vc.models.presentation import OID4VPPresentation
from oid4vc.models.presentation_definition import OID4VPPresDef
from oid4vc.models.request import OID4VPRequest
from oid4vc.public_routes import verification
from oid4vc.public_routes.constants import EXTERNAL_REQUEST_LIFETIME
from oid4vc.routes import vp_request

from .test_x509_identity import (  # noqa: F401
    admin,
    body_of,
    call,
    csr_and_leaf,
    pem,
    root,
    wallet_key,
)

DNS = "verify.example.org"
REPLY = f"https://{DNS}/api/example/oid4vp/response"
VP_FORMATS = {"dc+sd-jwt": {"sd-jwt_alg_values": ["ES256"]}}


async def register(admin, root, response_uri=REPLY, dns_name=DNS):
    _, leaf = await csr_and_leaf(admin, root, dns_name=dns_name)
    body = {
        "cert_chain_pem": pem(leaf),
        "client_id_scheme": "x509_san_dns",
        "client_id": dns_name,
    }
    if response_uri is not None:
        body["response_uri"] = response_uri
    return body_of(await call(vp_request.register_x509_identity, admin, body=body))


async def create(admin, profile, **extra):
    async with profile.session() as session:
        query = DCQLQuery(credentials=[])
        await query.save(session)
    response = await call(
        vp_request.create_oid4vp_request,
        admin,
        body={
            "dcql_query_id": query.dcql_query_id,
            "vp_formats": VP_FORMATS,
            **extra,
        },
    )
    return body_of(response)


async def fetch(admin, created):
    return await call(
        verification.get_request,
        admin,
        match_info={"request_id": created["request"]["request_id"]},
    )


def part(token: str, index: int) -> dict:
    value = token.split(".")[index]
    return json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))


@pytest.mark.asyncio
async def test_create_returns_what_the_external_service_needs(admin, root, profile):
    assert (await register(admin, root))["response_uri"] == REPLY
    first = await create(admin, profile)
    second = await create(admin, profile)

    assert first["presentation"]["response_uri"] == REPLY
    assert first["presentation"]["client_id"] == f"x509_san_dns:{DNS}"
    assert len(first["presentation"]["nonce"]) >= 22
    assert first["presentation"]["nonce"] != second["presentation"]["nonce"]
    assert first["presentation"]["presentation_id"]
    assert first["request"]["expires_at"]


@pytest.mark.asyncio
async def test_signed_object_carries_the_returned_values(admin, root, profile):
    await register(admin, root)
    created = await create(admin, profile)
    response = await fetch(admin, created)

    assert response.headers["Content-Type"] == "application/oauth-authz-req+jwt"
    payload = part(response.text, 1)
    assert payload["response_uri"] == REPLY
    assert payload["nonce"] == created["presentation"]["nonce"]
    assert payload["state"] == created["presentation"]["presentation_id"]
    assert payload["client_id"] == f"x509_san_dns:{DNS}"
    assert payload["exp"] == created["request"]["expires_at"]
    assert payload["exp"] - payload["iat"] == EXTERNAL_REQUEST_LIFETIME
    header = part(response.text, 0)
    assert header["typ"] == "oauth-authz-req+jwt"
    assert header["x5c"]


@pytest.mark.asyncio
async def test_same_object_until_expiry_then_404(admin, root, profile, monkeypatch):
    await register(admin, root)
    created = await create(admin, profile)
    first = await fetch(admin, created)
    second = await fetch(admin, created)
    assert first.text == second.text
    assert second.headers["Content-Type"] == "application/oauth-authz-req+jwt"

    clock = MagicMock()
    clock.time.return_value = created["request"]["expires_at"]
    monkeypatch.setattr(verification, "time", clock)
    with pytest.raises(web.HTTPNotFound):
        await fetch(admin, created)
    async with profile.session() as session:
        with pytest.raises(StorageNotFoundError):
            await OID4VPRequest.retrieve_by_id(session, created["request"]["request_id"])


@pytest.mark.asyncio
async def test_a_response_posted_here_is_refused_and_changes_nothing(
    admin, root, profile, monkeypatch
):
    await register(admin, root)
    created = await create(admin, profile)
    await fetch(admin, created)
    verify = AsyncMock()
    monkeypatch.setattr(verification, "verify_dcql_presentation", verify)

    presentation_id = created["presentation"]["presentation_id"]
    form = {"vp_token": "{}", "state": presentation_id}
    request = MagicMock(match_info={"presentation_id": presentation_id})
    request.__getitem__.side_effect = lambda key: {"context": admin}[key]
    request.post = AsyncMock(return_value=form)
    with pytest.raises(web.HTTPNotFound):
        await verification.post_response(request)

    verify.assert_not_called()
    async with profile.session() as session:
        record = await OID4VPPresentation.retrieve_by_id(session, presentation_id)
    assert record.state == OID4VPPresentation.REQUEST_RETRIEVED
    assert record.verified is None


@pytest.mark.asyncio
@pytest.mark.parametrize("fetched_before", [False, True])
async def test_refused_when_the_address_changed_since_create(
    admin, root, profile, fetched_before
):
    await register(admin, root)
    created = await create(admin, profile)
    if fetched_before:
        await fetch(admin, created)
    await register(admin, root, response_uri=f"https://{DNS}/other")
    response = await fetch(admin, created)
    assert response.status == 409
    assert "response_uri changed" in response.text


@pytest.mark.asyncio
async def test_without_response_uri_nothing_changes(admin, root, profile):
    shown = await register(admin, root, response_uri=None)
    assert "response_uri" not in shown
    created = await create(admin, profile)
    assert "nonce" not in created["presentation"]
    assert "response_uri" not in created["presentation"]
    assert "expires_at" not in created["request"]

    response = await fetch(admin, created)
    payload = part(response.text, 1)
    presentation_id = created["presentation"]["presentation_id"]
    assert payload["response_uri"] == oid4vp_response_uri(
        profile.settings, presentation_id
    )
    assert payload["exp"] - payload["iat"] == 120
    assert response.headers["Content-Type"].startswith("text/plain")
    with pytest.raises(web.HTTPNotFound):  # still single use
        await fetch(admin, created)


@pytest.mark.asyncio
async def test_rollback_brings_back_the_address(admin, root):
    await register(admin, root)
    assert "response_uri" not in await register(admin, root, response_uri=None)
    shown = body_of(await call(vp_request.rollback_x509_identity, admin))
    assert shown["response_uri"] == REPLY


@pytest.mark.parametrize(
    "value",
    [
        "",
        None,
        7,
        f"http://{DNS}/r",
        f"https://{DNS}",
        f"https://{DNS}/",
        f"https://{DNS}/r/",
        f"https://{DNS}//r",
        f"https://{DNS}:8443/r",
        f"https://{DNS}:443/r",
        f"https://{DNS.title()}/r",
        f"https://{DNS}/r?x=1",
        f"https://{DNS}/r#x",
        f"https://{DNS}/r%2e",
        f"https://{DNS}/a/../r",
        f"https://{DNS}/r\n",
        f"https://{DNS}.evil.example/r",
        f"https://user@{DNS}/r",
        f"https://{DNS}@evil.example/r",
        f"https://{DNS}\\@evil.example/r",
        "https://other.example.org/r",
        f"https://{DNS}/" + "a" * 2048,
    ],
)
def test_bad_response_uri_is_refused(value):
    with pytest.raises(xid.X509IdentityError):
        xid.check_response_uri(value, xid.SCHEME_X509_SAN_DNS, DNS)


def test_response_uri_needs_san_dns_and_one_full_name():
    with pytest.raises(xid.X509IdentityError, match="x509_san_dns"):
        xid.check_response_uri(REPLY, xid.SCHEME_X509_HASH, None)
    with pytest.raises(xid.X509IdentityError, match="wildcard"):
        xid.check_response_uri(
            "https://*.example.org/r", xid.SCHEME_X509_SAN_DNS, "*.example.org"
        )


@pytest.mark.asyncio
async def test_register_refuses_a_bad_address_with_400(admin, root):
    with pytest.raises(web.HTTPBadRequest, match="same host as client_id"):
        await register(admin, root, response_uri="https://other.example.org/r")


@pytest.mark.asyncio
@pytest.mark.parametrize("acr", ["urn:example:acr:face", "urn:a:1 urn:b:2"])
async def test_acr_values_is_returned_and_signed(admin, root, profile, acr):
    await register(admin, root)
    created = await create(admin, profile, acr_values=acr)
    assert created["request"]["acr_values"] == acr
    first = await fetch(admin, created)
    assert part(first.text, 1)["acr_values"] == acr
    assert (await fetch(admin, created)).text == first.text


@pytest.mark.asyncio
async def test_acr_values_with_a_presentation_definition(admin, root, profile):
    await register(admin, root)
    async with profile.session() as session:
        pres_def = OID4VPPresDef(pres_def={"id": "p", "input_descriptors": []})
        await pres_def.save(session)
    created = body_of(
        await call(
            vp_request.create_oid4vp_request,
            admin,
            body={
                "pres_def_id": pres_def.pres_def_id,
                "vp_formats": VP_FORMATS,
                "acr_values": "urn:example:acr:face",
            },
        )
    )
    payload = part((await fetch(admin, created)).text, 1)
    assert payload["acr_values"] == "urn:example:acr:face"


@pytest.mark.asyncio
async def test_no_acr_values_leaves_it_out(admin, root, profile):
    await register(admin, root)
    created = await create(admin, profile)
    assert "acr_values" not in created["request"]
    assert "acr_values" not in part((await fetch(admin, created)).text, 1)


@pytest.mark.asyncio
@pytest.mark.parametrize("identity", [False, True])
async def test_acr_values_is_refused_when_this_plugin_verifies(
    admin, root, profile, identity
):
    if identity:
        await register(admin, root, response_uri=None)
    with pytest.raises(web.HTTPBadRequest) as refused:
        await create(admin, profile, acr_values="urn:example:acr:face")
    assert "does not check acr" in refused.value.reason
    async with profile.session() as session:
        assert await OID4VPRequest.query(session) == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "value",
    [
        "",
        " ",
        None,
        7,
        ["urn:a"],
        " urn:a",
        "urn:a ",
        "urn:a  urn:b",
        "urn:a\n",
        "urn:a\turn:b",
        'urn:"a',
        "urn:\\a",
        "urn:\u00e9",
        "a" * 513,
    ],
)
async def test_bad_acr_values_is_refused(admin, root, profile, value):
    await register(admin, root)
    with pytest.raises(web.HTTPBadRequest) as refused:
        await create(admin, profile, acr_values=value)
    assert "acr_values must be" in refused.value.reason


@pytest.mark.parametrize("name", ["192.0.2.10", "-a.example.org", "a-.example.org"])
def test_response_uri_needs_a_real_dns_name(name):
    with pytest.raises(xid.X509IdentityError, match="one full DNS name"):
        xid.check_response_uri(f"https://{name}/r", xid.SCHEME_X509_SAN_DNS, name)
