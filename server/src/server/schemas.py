from pydantic import BaseModel, Field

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
    password: str = Field(..., min_length=6, max_length=MAX_PASSWORD_LENGTH)
    public_identity_key: str | None = Field(default=None, max_length=4096)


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
