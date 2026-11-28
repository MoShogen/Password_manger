from pydantic import BaseModel, EmailStr, Field, ConfigDict

class RegisterIn(BaseModel):
    email: EmailStr
    account_password: str = Field(min_length=12, max_length=256)

class LoginIn(BaseModel):
    email: EmailStr
    account_password: str = Field(min_length=1, max_length=256)

class TokenIn(BaseModel):
    token: str = Field(min_length=20, max_length=256)

class ForgotPasswordIn(BaseModel):
    email: EmailStr

class ResetPasswordIn(BaseModel):
    token: str = Field(min_length=20, max_length=256)
    new_account_password: str = Field(min_length=12, max_length=256)

class VaultPutIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_revision: int = Field(ge=0)
    crypto_version: int = Field(ge=1, le=10)
    encrypted_payload: str = Field(min_length=32, max_length=7_000_000)
