"""OID4VP presentation verification endpoints."""

import json
import logging
import time
import uuid
from secrets import token_urlsafe
from typing import Any, Dict

from acapy_agent.admin.request_context import AdminRequestContext
from acapy_agent.messaging.models.base import BaseModelError
from acapy_agent.messaging.models.openapi import OpenAPISchema
from acapy_agent.protocols.present_proof.dif.pres_exch import (
    PresentationDefinition,
)
from acapy_agent.storage.error import StorageError, StorageNotFoundError
from aiohttp import web
from aiohttp_apispec import (
    docs,
    form_schema,
    match_info_schema,
)
from marshmallow import fields

from oid4vc.dcql import DCQLQueryEvaluator
from oid4vc.jwt import jwt_sign
from oid4vc.models.dcql_query import DCQLQuery
from oid4vc.models.presentation import OID4VPPresentation
from oid4vc.models.presentation_definition import OID4VPPresDef
from oid4vc.models.request import OID4VPRequest
from oid4vc.pex import (
    PexVerifyResult,
    PresentationExchangeEvaluator,
    PresentationSubmission,
)

from ..config import oid4vp_response_uri
from ..cred_processor import CredProcessors
from ..did_utils import retrieve_or_create_did_jwk
from ..x509_identity import (
    X509IdentityUnusable,
    conflict_response,
    resolve_client_identity,
)
from .constants import EXTERNAL_REQUEST_LIFETIME, NONCE_BYTES

LOGGER = logging.getLogger(__name__)

# Stored in record.errors when presentation processing fails unexpectedly.
PROCESSING_ERROR = "Processing error: the presentation could not be processed"


class OID4VPRequestIDMatchSchema(OpenAPISchema):
    """Path parameters and validators for request taking request id."""

    request_id = fields.Str(
        required=True,
        metadata={
            "description": "OID4VP Request identifier",
        },
    )


def _build_client_metadata(
    vp_formats: Dict[str, Any], *, include_final_format_name: bool
) -> Dict[str, Any]:
    """Build client metadata for the selected OID4VP interoperability mode."""
    metadata = {
        "vp_formats": vp_formats,
        "authorization_signed_response_alg": "ES256",
    }
    if include_final_format_name:
        metadata["vp_formats_supported"] = vp_formats
    return metadata


def _request_object_response(token: str) -> web.Response:
    """Return a request object with its registered media type (RFC 9101, 5.2.3)."""
    return web.Response(
        body=token.encode(),
        content_type="application/oauth-authz-req+jwt",
        headers={"Cache-Control": "no-store"},
    )


@docs(tags=["oid4vp"], summary="Retrive OID4VP authorization request token")
@match_info_schema(OID4VPRequestIDMatchSchema())
async def get_request(request: web.Request):
    """Get an OID4VP Request token."""
    context: AdminRequestContext = request["context"]
    request_id = request.match_info["request_id"]
    pres_def = None
    dcql_query = None

    try:
        async with context.session() as session:
            record = await OID4VPRequest.retrieve_by_id(session, request_id)
            if record.expires_at is not None and time.time() >= record.expires_at:
                await record.delete_record(session)
                raise web.HTTPNotFound(reason="The request has expired")
            # An identity that cannot sign (expired, or failing its checks)
            # stops the request before it is used up: no fallback to did:jwk.
            try:
                identity = await resolve_client_identity(
                    session, context.profile.settings
                )
            except X509IdentityUnusable as err:
                return conflict_response(str(err))

            pres = await OID4VPPresentation.retrieve_by_request_id(
                session=session, request_id=request_id
            )
            jwk = await retrieve_or_create_did_jwk(session)
            # Use the X.509 identity's client_id when one is registered
            # (x509_hash:{hash} or x509_san_dns:{dns_name}); otherwise did:jwk.
            # OID4VP Final encodes the scheme as a URI prefix in client_id.
            effective_client_id = identity.client_id if identity else jwk.did
            # The link from create carries the client_id of that moment, and
            # OpenID4VP 1.0 5.10.1 needs the request object's to be identical.
            # If the identity changed since (registered, renewed, rolled back
            # or deleted), stop clearly instead of sending a mismatch.
            if pres.client_id and pres.client_id != effective_client_id:
                return conflict_response(
                    "The verifier identity changed after this request "
                    "was created; create a new request"
                )
            if pres.response_uri:
                # The response goes to an external service, which already holds
                # this nonce. The same signed object is served until it expires,
                # so a wallet can retry a failed fetch.
                if not identity or identity.response_uri != pres.response_uri:
                    return conflict_response(
                        "The verifier identity's response_uri changed after this "
                        "request was created; create a new request"
                    )
                if record.request_object:
                    return _request_object_response(record.request_object)
            else:
                await record.delete_record(session)
                pres.nonce = token_urlsafe(NONCE_BYTES)

            if record.pres_def_id:
                pres_def = await OID4VPPresDef.retrieve_by_id(session, record.pres_def_id)
            elif record.dcql_query_id:
                dcql_query = await DCQLQuery.retrieve_by_id(session, record.dcql_query_id)

            pres.state = OID4VPPresentation.REQUEST_RETRIEVED
            pres.client_id = effective_client_id
            await pres.save(session=session, reason="Retrieved presentation request")

    except StorageNotFoundError as err:
        raise web.HTTPNotFound(reason=err.roll_up) from err
    except (StorageError, BaseModelError) as err:
        raise web.HTTPBadRequest(reason=err.roll_up) from err

    if pres.response_uri:
        expires = record.expires_at
        issued = expires - EXTERNAL_REQUEST_LIFETIME
    else:
        issued = int(time.time())
        expires = issued + 120
    payload = {
        "iss": effective_client_id,
        # NOTE: Do NOT include 'sub' equal to client_id in OID4VP JAR.
        # RFC 7519: sub identifies the principal that is the subject of the JWT,
        # but the JAR does not have a meaningful 'subject'.  Including sub=client_id
        # triggers a security warning (potential for use as client auth assertion).
        "iat": issued,
        "nbf": issued,
        "exp": expires,
        "jti": str(uuid.uuid4()),
        # client_id: for an X.509 identity, "x509_hash:{base64url SHA-256 of
        # the leaf}" or "x509_san_dns:{dns_name}"; for did:jwk, the DID itself.
        # NOTE: Do NOT include "client_id_scheme" in OID4VP Final (ID3+): the
        # scheme is encoded as a URI prefix in client_id itself.
        # The x5c cert chain in the JWT header establishes the x509 binding.
        # Do NOT add a separate client_id_scheme parameter — it causes failures.
        "client_id": effective_client_id,
        # The mdoc verifier rebuilds the same value (oid4vp_response_uri).
        "response_uri": pres.response_uri
        or oid4vp_response_uri(context.profile.settings, pres.presentation_id),
        "state": pres.presentation_id,
        "nonce": pres.nonce,
        "id_token_signing_alg_values_supported": ["ES256", "EdDSA"],
        "request_object_signing_alg_values_supported": ["ES256", "EdDSA"],
        "response_types_supported": ["id_token", "vp_token"],
        "scopes_supported": ["openid", "vp_token"],
        "subject_types_supported": ["pairwise"],
        "subject_syntax_types_supported": ["urn:ietf:params:oauth:jwk-thumbprint"],
        # OID4VP Final: vp_formats_supported MUST be inside client_metadata when
        # using x509_san_dns (verifier has no metadata document URL). Keep the
        # pre-final vp_formats aliases for broad wallet compatibility.
        "client_metadata": _build_client_metadata(
            record.vp_formats,
            # The final-spec flows use an X.509 client_id. Current Credo
            # did:jwk holders still infer a pre-final version from vp_formats.
            include_final_format_name=identity is not None,
        ),
        "vp_formats": record.vp_formats,
        "response_type": "vp_token",
        "response_mode": "direct_post",
        # NOTE: Do NOT include "scope" here. The @openid4vc/openid4vp library
        # validates that EXACTLY ONE of {scope, presentation_definition,
        # presentation_definition_uri, dcql_query} is present. Including scope
        # alongside presentation_definition or dcql_query causes a validation error.
    }
    if pres_def is not None:
        payload["presentation_definition"] = pres_def.pres_def
    if dcql_query is not None:
        payload["dcql_query"] = dcql_query.record_value
    if record.acr_values is not None:
        payload["acr_values"] = record.acr_values

    if identity:
        headers = {
            "x5c": identity.x5c,
            "typ": "oauth-authz-req+jwt",
            "alg": "ES256",
        }
        signing_vm = identity.verification_method
    else:
        headers = {
            "kid": f"{jwk.did}#0",
            "typ": "oauth-authz-req+jwt",
        }
        signing_vm = f"{jwk.did}#0"

    token = await jwt_sign(
        profile=context.profile,
        payload=payload,
        headers=headers,
        verification_method=signing_vm,
    )

    LOGGER.debug("TOKEN: %s", token)

    if pres.response_uri:
        record.request_object = token
        async with context.session() as session:
            await record.save(session=session, reason="Signed request object")
        return _request_object_response(token)

    return web.Response(text=token)


class OID4VPPresentationIDMatchSchema(OpenAPISchema):
    """Path parameters and validators for request taking request id."""

    presentation_id = fields.Str(
        required=True,
        metadata={
            "description": "OID4VP Presentation identifier",
        },
    )


class PostOID4VPResponseSchema(OpenAPISchema):
    """Schema for ..."""

    presentation_submission = fields.Str(required=False, metadata={"description": ""})

    vp_token = fields.Str(
        required=True,
        metadata={
            "description": "",
        },
    )

    state = fields.Str(
        required=False, metadata={"description": "State describing the presentation"}
    )


async def verify_dcql_presentation(
    profile,
    vp_token: Dict[str, Any],
    dcql_query_id: str,
    presentation: OID4VPPresentation,
):
    """Verify a received presentation."""

    LOGGER.debug("Got: %s", vp_token)

    async with profile.session() as session:
        dcql_query = await DCQLQuery.retrieve_by_id(
            session,
            dcql_query_id,
        )

    evaluator = DCQLQueryEvaluator.compile(dcql_query)
    result = await evaluator.verify(profile, vp_token, presentation)
    return result


async def verify_pres_def_presentation(
    profile,
    submission: PresentationSubmission,
    vp_token: str,
    pres_def_id: str,
    presentation: OID4VPPresentation,
):
    """Verify a received presentation."""

    LOGGER.debug("Got: %s %s", submission, vp_token)

    processors = profile.inject(CredProcessors)
    if not submission.descriptor_maps:
        raise web.HTTPBadRequest(reason="Descriptor map of submission must not be empty")

    # TODO: Support longer descriptor map arrays
    if len(submission.descriptor_maps) != 1:
        raise web.HTTPBadRequest(
            reason="Descriptor map of length greater than 1 is not supported at this time"
        )

    verifier = processors.pres_verifier_for_format(submission.descriptor_maps[0].fmt)
    LOGGER.debug("VERIFIER: %s", verifier)

    vp_result = await verifier.verify_presentation(
        profile=profile,
        presentation=vp_token,
        presentation_record=presentation,
    )

    if not vp_result.verified:
        error_msg = (
            vp_result.payload.get("error", "Presentation verification failed")
            if isinstance(vp_result.payload, dict)
            else "Presentation verification failed"
        )
        if isinstance(error_msg, list):
            error_msg = "; ".join(str(e) for e in error_msg)
        return PexVerifyResult(details=str(error_msg))

    async with profile.session() as session:
        pres_def_entry = await OID4VPPresDef.retrieve_by_id(
            session,
            pres_def_id,
        )

        pres_def = PresentationDefinition.deserialize(pres_def_entry.pres_def)

    evaluator = PresentationExchangeEvaluator.compile(pres_def)

    # For mso_mdoc presentations, vp_result.payload is an already-decoded claims
    # dict.  The presentation_submission from wallets (e.g. waltid) typically
    # references $.documents[N] which is a path into the raw DeviceResponse CBOR,
    # not the decoded dict.  Wrap the decoded payload so that $.documents[0]
    # correctly resolves to the pre-verified claims.
    item = submission.descriptor_maps[0]
    if (
        item.path_nested
        and item.path_nested.path
        and ".documents[" in item.path_nested.path
    ):
        eval_presentation: dict = {"documents": [vp_result.payload]}
    else:
        eval_presentation = vp_result.payload

    result = await evaluator.verify(profile, submission, eval_presentation)
    return result


@docs(tags=["oid4vp"], summary="Provide OID4VP presentation")
@match_info_schema(OID4VPPresentationIDMatchSchema())
@form_schema(PostOID4VPResponseSchema())
async def post_response(request: web.Request):
    """Post an OID4VP Response."""
    context: AdminRequestContext = request["context"]
    presentation_id = request.match_info["presentation_id"]

    form = await request.post()

    # DEBUG: log raw POST form body
    LOGGER.debug("OID4VP POST form keys: %s", list(form.keys()))
    raw_vp_token = form.get("vp_token")
    LOGGER.debug(
        "OID4VP POST vp_token (first 200 chars): %r",
        raw_vp_token[:200] if isinstance(raw_vp_token, str) else raw_vp_token,
    )
    LOGGER.debug(
        "OID4VP POST presentation_submission (first 500 chars): %r",
        form.get("presentation_submission", "<MISSING>")[:500]
        if isinstance(form.get("presentation_submission"), str)
        else form.get("presentation_submission", "<MISSING>"),
    )
    LOGGER.debug("OID4VP POST state: %r", form.get("state"))

    # presentation_submission is only present for PEX (pres_def) presentations;
    # DCQL presentations omit it and send vp_token as a JSON object instead.
    raw_submission = form.get("presentation_submission")
    presentation_submission = (
        PresentationSubmission.from_json(raw_submission)
        if isinstance(raw_submission, str)
        else None
    )

    vp_token = form.get("vp_token")
    state = form.get("state")

    if state and state != presentation_id:
        raise web.HTTPBadRequest(reason="`state` must match the presentation id")

    async with context.session() as session:
        record = await OID4VPPresentation.retrieve_by_id(session, presentation_id)

    if record.response_uri:
        # Verified by the external service only: never give it a verdict here.
        raise web.HTTPNotFound(reason="This presentation is not answered here")

    try:
        if not isinstance(vp_token, str):
            raise web.HTTPBadRequest(reason="vp_token must be a string")

        if record.pres_def_id:
            if presentation_submission is None:
                raise web.HTTPBadRequest(
                    reason="presentation_submission is required for PEX presentations"
                )
            verify_result = await verify_pres_def_presentation(
                profile=context.profile,
                submission=presentation_submission,
                vp_token=vp_token,
                pres_def_id=record.pres_def_id,
                presentation=record,
            )
        elif record.dcql_query_id:
            verify_result = await verify_dcql_presentation(
                profile=context.profile,
                vp_token=json.loads(vp_token),
                dcql_query_id=record.dcql_query_id,
                presentation=record,
            )
        else:
            LOGGER.error("Record %s has neither pres_def_id or dcql_query_id", record)
            raise web.HTTPInternalServerError(reason="Something went wrong")

    except StorageNotFoundError as err:
        raise web.HTTPNotFound(reason=err.roll_up) from err
    except (StorageError, BaseModelError) as err:
        raise web.HTTPBadRequest(reason=err.roll_up) from err
    except Exception as err:
        # Catch all other exceptions (e.g. CredProcessorError, unsupported format),
        # save the record as invalid so the holder gets a response and callers can
        # observe the failure rather than timing out on request-retrieved.
        error_msg = str(err)
        LOGGER.exception(
            "Unexpected error processing presentation %s: %s",
            presentation_id,
            error_msg,
        )
        record.state = OID4VPPresentation.PRESENTATION_INVALID
        # A fixed message: the exception text can come from parsing holder
        # data, and record.errors reaches the admin API and webhooks. The
        # detail is in the log above.
        record.errors = [PROCESSING_ERROR]
        record.verified = False
        record.matched_credentials = {}
        async with context.session() as session:
            await record.save(session, reason="Presentation processing failed")
        return web.json_response({})

    if verify_result.verified:
        record.state = OID4VPPresentation.PRESENTATION_VALID
    else:
        record.state = OID4VPPresentation.PRESENTATION_INVALID
        assert verify_result.details
        record.errors = [verify_result.details]

    record.verified = verify_result.verified
    record.matched_credentials = (
        verify_result.descriptor_id_to_claims
        if isinstance(verify_result, PexVerifyResult)
        else verify_result.cred_query_id_to_claims
    )

    async with context.session() as session:
        await record.save(
            session,
            reason=f"Presentation verified: {verify_result.verified}",
        )

    LOGGER.debug("Presentation result: %s", record.verified)
    # OID4VP Final §6.2: verifier MUST return a JSON response body.
    # If no redirect_uri is required, return an empty JSON object.
    return web.json_response({})
