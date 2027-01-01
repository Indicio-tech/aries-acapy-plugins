"""Request model for OID4VP."""

from typing import Any, Dict, Optional

from acapy_agent.messaging.models.base_record import BaseRecord, BaseRecordSchema
from marshmallow import fields


class OID4VPRequest(BaseRecord):
    """Class for OpenID4VP Requests."""

    class Meta:
        """OID4VPRequest Metadata."""

        schema_class = "OID4VPRequestSchema"

    RECORD_ID_NAME = "request_id"
    RECORD_TYPE = "oid4vp"
    RECORD_TOPIC = "oid4vp"
    TAG_NAMES = {"pres_def_id", "dcql_query_id"}

    def __init__(
        self,
        *,
        request_id: Optional[str] = None,
        pres_def_id: Optional[str] = None,
        dcql_query_id: Optional[str] = None,
        vp_formats: Dict[str, Any],
        expires_at: Optional[int] = None,
        request_object: Optional[str] = None,
        acr_values: Optional[str] = None,
        **kwargs,
    ) -> None:
        """Initialize a OID4VPRequest instance."""

        super().__init__(request_id, **kwargs)

        self.pres_def_id = pres_def_id
        self.dcql_query_id = dcql_query_id
        self.vp_formats = vp_formats
        # Only for a request answered at an external response_uri: when it stops
        # being served, and the signed object once it has been fetched.
        self.expires_at = expires_at
        self.request_object = request_object
        self.acr_values = acr_values

    @property
    def request_id(self) -> str:
        """Accessor for the ID associated with this request record."""

        return self._id

    @property
    def record_value(self) -> dict:
        """Return dict representation of the exchange record for storage."""
        result: dict = {"vp_formats": self.vp_formats}
        if self.pres_def_id is not None:
            result["pres_def_id"] = self.pres_def_id
        if self.dcql_query_id is not None:
            result["dcql_query_id"] = self.dcql_query_id
        # Left out when unset, so other requests are stored as before.
        if self.expires_at is not None:
            result["expires_at"] = self.expires_at
        if self.request_object is not None:
            result["request_object"] = self.request_object
        if self.acr_values is not None:
            result["acr_values"] = self.acr_values
        return result


class OID4VPRequestSchema(BaseRecordSchema):
    """OID4VP Request Schema."""

    class Meta:
        """OID4VP Request Schema Metadata."""

        model_class = "OID4VPRequest"

    request_id = fields.Str(
        required=False,
        metadata={
            "description": "Request identifier",
        },
    )

    pres_def_id = fields.Str(
        required=False,
        metadata={
            "description": "Identifier used to identify presentation definition",
        },
    )

    dcql_query_id = fields.Str(
        required=False,
        metadata={
            "description": "Identifier used to identify DCQL Query",
        },
    )

    vp_formats = fields.Dict(
        required=True,
        metadata={
            "description": "Expected presentation formats from the holder",
        },
    )

    expires_at = fields.Int(
        required=False,
        metadata={
            "description": (
                "When the request stops being served, in seconds since the epoch. "
                "Only for a request answered at an external response_uri"
            ),
        },
    )

    acr_values = fields.Str(
        required=False,
        metadata={
            "description": (
                "Authentication context classes the wallet is asked for, separated "
                "by spaces. Only for a request answered at an external response_uri"
            ),
        },
    )
