from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import BaseModel, Field, field_validator

from .limits import (
    MAX_PASSWORD_LENGTH,
    MAX_USERNAME_LENGTH,
    MIN_USERNAME_LENGTH,
    USERNAME_PATTERN,
)


class RegisterRequest(BaseModel):
    username: str = Field(
        ...,
        min_length=MIN_USERNAME_LENGTH,
        max_length=MAX_USERNAME_LENGTH,
        pattern=USERNAME_PATTERN,
    )
    password: str = Field(..., min_length=12, max_length=MAX_PASSWORD_LENGTH)
    public_identity_key: str | None = Field(default=None, max_length=4096)

    @field_validator("public_identity_key")
    @classmethod
    def validate_public_identity_key(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            public_key = serialization.load_pem_public_key(value.encode("utf-8"))
        except (ValueError, TypeError) as exc:
            raise ValueError("Chave de identidade pública inválida.") from exc
        if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
            public_key.curve, ec.SECP384R1
        ):
            raise ValueError("A chave de identidade deve usar a curva SECP384R1.")
        return value


class IdentityKeyUpdateRequest(BaseModel):
    public_identity_key: str = Field(..., min_length=1, max_length=4096)

    @field_validator("public_identity_key")
    @classmethod
    def validate_public_identity_key(cls, value: str) -> str:
        try:
            public_key = serialization.load_pem_public_key(value.encode("utf-8"))
        except (ValueError, TypeError) as exc:
            raise ValueError("Chave de identidade pública inválida.") from exc
        if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
            public_key.curve, ec.SECP384R1
        ):
            raise ValueError("A chave de identidade deve usar a curva SECP384R1.")
        return value

class LoginRequest(BaseModel):
    username: str = Field(
        ...,
        min_length=MIN_USERNAME_LENGTH,
        max_length=MAX_USERNAME_LENGTH,
        pattern=USERNAME_PATTERN,
    )
    password: str = Field(..., max_length=MAX_PASSWORD_LENGTH)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str


class UserPublic(BaseModel):
    username: str
    public_identity_key: str | None = None
    created_at: str


class FriendsListResponse(BaseModel):
    friends: list[str]
    pending_received: list[str]
    pending_sent: list[str]
