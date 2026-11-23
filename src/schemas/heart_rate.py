from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from src.models.heart_rate import DEFAULT_WIDGET_META_ID


class HeartRateData(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    heart_rate: int = Field(gt=0, description="Heart rate in beats per minute")


class HeartRateSample(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    measured_at: int = Field(description="Unix timestamp in milliseconds")
    data: HeartRateData


HeartRateLatestResponse = HeartRateSample


class BatteryLevelPayload(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    percent: int = Field(ge=0, le=100, description="Device battery percentage (0-100)")


class BatteryLevelData(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    battery_level: BatteryLevelPayload


class BatteryLevelSample(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    measured_at: int = Field(description="Unix timestamp in milliseconds")
    data: BatteryLevelData


BatteryLevelLatestResponse = BatteryLevelSample


class TelemetryWriteData(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    heart_rate: int | float | None = Field(
        default=None, description="Heart rate in beats per minute"
    )
    battery_level: dict[str, Any] | int | None = Field(
        default=None, description="Battery level of the measuring device"
    )
    battery: int | float | None = Field(
        default=None, description="Battery percentage alias (0-100)"
    )


class HeartRateWriteRequest(BaseModel):
    measured_at: int | str | None = Field(
        default=None, description="Unix timestamp in milliseconds or ISO-8601 string"
    )
    data: TelemetryWriteData


class WatchPairInitResponse(BaseModel):
    code: str = Field(description="6-digit pairing code")
    expires_in: int = Field(description="Seconds until pairing code expires")


class WatchPairPollResponse(BaseModel):
    status: str = Field(description="'pending' or 'approved'")
    access_token: str | None = None
    server_url: str | None = None


class WatchPairApproveRequest(BaseModel):
    code: str = Field(min_length=6, max_length=6, description="6-digit pairing code shown on watch")
    device_name: str = Field(default="Wear OS Watch", max_length=64)


class HeartRateStatisticsResponse(BaseModel):
    maximum_beats_per_minute: int
    minimum_beats_per_minute: int
    average_beats_per_minute: int
    streamed_duration_in_seconds: int
    calories_burned_in_kcal: int


class DailyHeartRatePoint(BaseModel):
    date: str = Field(description="UTC calendar date (YYYY-MM-DD)")
    min_bpm: int
    avg_bpm: float
    max_bpm: int
    resting_bpm: int = Field(description="Estimated resting BPM (10th percentile)")
    sample_count: int
    zone_resting_min: float = Field(description="Minutes spent below 95 BPM")
    zone_light_min: float = Field(description="Minutes spent between 95 and 119 BPM")
    zone_cardio_min: float = Field(description="Minutes spent between 120 and 144 BPM")
    zone_peak_min: float = Field(description="Minutes spent at or above 145 BPM")


class DailyHeartRateHistoryResponse(BaseModel):
    days: list[DailyHeartRatePoint]


class IngestionPausePayload(BaseModel):
    id: str
    started_at: str
    ends_at: str


class IngestionPauseRequest(BaseModel):
    duration_seconds: int = Field(default=300, ge=1, le=86400)


class WidgetEntitySchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    meta_id: str = DEFAULT_WIDGET_META_ID
    configuration: dict[str, Any] = Field(default_factory=dict)
    name: str
    premium: bool = False


class WidgetCreateRequest(BaseModel):
    meta_id: str = DEFAULT_WIDGET_META_ID
    name: str = Field(min_length=1, max_length=128)
    configuration: dict[str, Any] = Field(default_factory=dict)


class WidgetUpdateRequest(BaseModel):
    name: str | None = Field(default=None, max_length=128)
    configuration: dict[str, Any] = Field(default_factory=dict)


class WidgetSingleResponse(BaseModel):
    widget: WidgetEntitySchema


class WidgetListResponse(BaseModel):
    widgets: list[WidgetEntitySchema]


class PublicWidgetOverlayResponse(BaseModel):
    widget: WidgetEntitySchema
    latest_heart_rate: int | None = None
    latest_battery_percent: int | None = None
    measured_at: int | None = None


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


class SessionBridgeStartRequest(BaseModel):
    session_id: str = Field(
        min_length=1,
        max_length=256,
        description="External device/session ID or full session URL",
    )


class SessionBridgeStatusResponse(BaseModel):
    active: bool
    session_id: str | None = None
    status: str = Field(description="disconnected, connecting, connected, reconnecting, or error")
    last_bpm: int | None = None
    last_received_at: int | None = None
    error: str | None = None
