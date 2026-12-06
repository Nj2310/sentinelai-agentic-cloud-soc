"""
SentinelAI - Secure AWS Configuration

Provides validated configuration for optional AWS CloudTrail
ingestion and controlled synthetic dataset selection without
storing or retrieving AWS credentials.
"""

import os
import re
from dataclasses import dataclass


DEFAULT_DATA_SOURCE = "synthetic"
DEFAULT_SYNTHETIC_DATASET = "baseline"

DEFAULT_AWS_REGION = "us-east-1"
DEFAULT_LOOKBACK_HOURS = 24
DEFAULT_MAX_EVENTS = 500

MAX_LOOKBACK_HOURS = 2160
MAX_ALLOWED_EVENTS = 5000

SUPPORTED_DATA_SOURCES = frozenset({
    "synthetic",
    "aws",
})

SUPPORTED_SYNTHETIC_DATASETS = frozenset({
    "baseline",
    "advanced",
})


class AWSConfigurationError(ValueError):
    """Raised when SentinelAI configuration is invalid."""


@dataclass(frozen=True)
class AWSConfig:
    """Immutable configuration for CloudTrail ingestion."""

    data_source: str = DEFAULT_DATA_SOURCE
    region: str = DEFAULT_AWS_REGION
    profile: str | None = None
    lookback_hours: int = DEFAULT_LOOKBACK_HOURS
    max_events: int = DEFAULT_MAX_EVENTS
    synthetic_dataset: str = DEFAULT_SYNTHETIC_DATASET

    def __post_init__(self):
        """Validate configuration during object creation."""

        if (
            not isinstance(self.data_source, str)
            or self.data_source not in SUPPORTED_DATA_SOURCES
        ):
            raise AWSConfigurationError(
                "Data source must be 'synthetic' or 'aws'."
            )

        if (
            not isinstance(self.synthetic_dataset, str)
            or self.synthetic_dataset
            not in SUPPORTED_SYNTHETIC_DATASETS
        ):
            raise AWSConfigurationError(
                "Synthetic dataset must be "
                "'baseline' or 'advanced'."
            )

        if (
            self.data_source == "aws"
            and self.synthetic_dataset != DEFAULT_SYNTHETIC_DATASET
        ):
            raise AWSConfigurationError(
                "Advanced synthetic datasets cannot "
                "be selected in AWS mode."
            )

        if not isinstance(self.region, str) or not re.fullmatch(
            r"[a-z]{2}(?:-[a-z0-9]+)+-\d+",
            self.region,
        ):
            raise AWSConfigurationError(
                "Invalid AWS region format."
            )

        if self.profile is not None:
            if (
                not isinstance(self.profile, str)
                or not self.profile.strip()
                or len(self.profile) > 128
                or any(
                    ord(character) < 32 or ord(character) == 127
                    for character in self.profile
                )
            ):
                raise AWSConfigurationError(
                    "Invalid AWS profile name."
                )

        if (
            type(self.lookback_hours) is not int
            or not 1 <= self.lookback_hours <= MAX_LOOKBACK_HOURS
        ):
            raise AWSConfigurationError(
                f"Lookback hours must be between "
                f"1 and {MAX_LOOKBACK_HOURS}."
            )

        if (
            type(self.max_events) is not int
            or not 1 <= self.max_events <= MAX_ALLOWED_EVENTS
        ):
            raise AWSConfigurationError(
                f"Maximum events must be between "
                f"1 and {MAX_ALLOWED_EVENTS}."
            )

    @property
    def aws_enabled(self) -> bool:
        """Return whether AWS ingestion is explicitly enabled."""

        return self.data_source == "aws"


def read_integer_setting(name: str, default: int) -> int:
    """Read an integer environment variable safely."""

    raw_value = os.getenv(name)

    if raw_value is None:
        return default

    try:
        return int(raw_value.strip())

    except ValueError:
        raise AWSConfigurationError(
            f"{name} must contain a valid integer."
        ) from None


def load_aws_config() -> AWSConfig:
    """Load and validate SentinelAI environment configuration."""

    data_source = os.getenv(
        "SENTINELAI_DATA_SOURCE",
        DEFAULT_DATA_SOURCE,
    ).strip().lower()

    synthetic_dataset = os.getenv(
        "SENTINELAI_SYNTHETIC_DATASET",
        DEFAULT_SYNTHETIC_DATASET,
    ).strip().lower()

    region = os.getenv(
        "SENTINELAI_AWS_REGION",
        DEFAULT_AWS_REGION,
    ).strip().lower()

    profile = os.getenv("SENTINELAI_AWS_PROFILE")

    if profile is not None:
        profile = profile.strip()

    lookback_hours = read_integer_setting(
        "SENTINELAI_AWS_LOOKBACK_HOURS",
        DEFAULT_LOOKBACK_HOURS,
    )

    max_events = read_integer_setting(
        "SENTINELAI_AWS_MAX_EVENTS",
        DEFAULT_MAX_EVENTS,
    )

    return AWSConfig(
        data_source=data_source,
        region=region,
        profile=profile,
        lookback_hours=lookback_hours,
        max_events=max_events,
        synthetic_dataset=synthetic_dataset,
    )