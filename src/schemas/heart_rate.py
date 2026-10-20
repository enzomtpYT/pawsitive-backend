from pydantic import BaseModel, ConfigDict, Field


class HeartRateData(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    heart_rate: int = Field(gt=0, description="Heart rate in beats per minute")


class HeartRateSample(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    measured_at: int = Field(description="Unix timestamp in milliseconds")
    data: HeartRateData


HeartRateLatestResponse = HeartRateSample


class HeartRateWriteRequest(BaseModel):
    measured_at: int = Field(description="Unix timestamp in milliseconds")
    data: HeartRateData


class TokenValidationResponse(BaseModel):
    token: str
    client_id: str
    expires_in: int
    profile_id: str | None = None
    scopes: list[str] = Field(default_factory=list)


class ProfileResponse(BaseModel):
    channel: str = ""
    username: str
    mobile_login: bool = True
    heart_rate: bool = True


class TokenRevokeRequest(BaseModel):
    token: str
