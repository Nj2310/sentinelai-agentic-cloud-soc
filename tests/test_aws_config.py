"""Tests for secure AWS configuration."""

import pytest

from src.aws_config import (
    AWSConfig,
    AWSConfigurationError,
    load_aws_config,
)


ENVIRONMENT_VARIABLES = [
    "SENTINELAI_DATA_SOURCE",
    "SENTINELAI_AWS_REGION",
    "SENTINELAI_AWS_PROFILE",
    "SENTINELAI_AWS_LOOKBACK_HOURS",
    "SENTINELAI_AWS_MAX_EVENTS",
    "SENTINELAI_SYNTHETIC_DATASET",
]


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    """Isolate tests from inherited runtime configuration."""

    for name in ENVIRONMENT_VARIABLES:
        monkeypatch.delenv(name, raising=False)


def test_secure_defaults():
    config = AWSConfig()

    assert config.data_source == "synthetic"
    assert config.aws_enabled is False
    assert config.region == "us-east-1"
    assert config.profile is None
    assert config.lookback_hours == 24
    assert config.max_events == 500
    assert config.synthetic_dataset == "baseline"


def test_explicit_aws_activation():
    config = AWSConfig(
        data_source="aws",
        region="us-west-2",
        profile="sentinelai-readonly",
        lookback_hours=12,
        max_events=100,
    )

    assert config.aws_enabled is True
    assert config.region == "us-west-2"
    assert config.profile == "sentinelai-readonly"
    assert config.lookback_hours == 12
    assert config.max_events == 100
    assert config.synthetic_dataset == "baseline"


@pytest.mark.parametrize(
    "settings",
    [
        {"data_source": "unsupported"},
        {"region": "invalid-region"},
        {"profile": ""},
        {"profile": "bad\nprofile"},
        {"profile": "x" * 129},
        {"lookback_hours": 0},
        {"lookback_hours": 2161},
        {"lookback_hours": True},
        {"max_events": 0},
        {"max_events": 5001},
        {"max_events": True},
        {"max_events": 1.5},
    ],
)
def test_invalid_configuration_rejected(settings):
    with pytest.raises(AWSConfigurationError):
        AWSConfig(**settings)


def test_environment_defaults():
    assert load_aws_config() == AWSConfig()


def test_environment_configuration(monkeypatch):
    monkeypatch.setenv("SENTINELAI_DATA_SOURCE", " AWS ")
    monkeypatch.setenv("SENTINELAI_AWS_REGION", " US-WEST-2 ")
    monkeypatch.setenv(
        "SENTINELAI_AWS_PROFILE",
        "sentinelai-readonly",
    )
    monkeypatch.setenv(
        "SENTINELAI_AWS_LOOKBACK_HOURS", "48"
    )
    monkeypatch.setenv(
        "SENTINELAI_AWS_MAX_EVENTS", "250"
    )

    config = load_aws_config()

    assert config.aws_enabled is True
    assert config.region == "us-west-2"
    assert config.profile == "sentinelai-readonly"
    assert config.lookback_hours == 48
    assert config.max_events == 250
    assert config.synthetic_dataset == "baseline"


@pytest.mark.parametrize(
    "variable",
    [
        "SENTINELAI_AWS_LOOKBACK_HOURS",
        "SENTINELAI_AWS_MAX_EVENTS",
    ],
)
def test_invalid_environment_integer(monkeypatch, variable):
    monkeypatch.setenv(variable, "invalid")

    with pytest.raises(AWSConfigurationError):
        load_aws_config()


def test_configuration_boundaries():
    config = AWSConfig(
        lookback_hours=2160,
        max_events=5000,
    )

    assert config.lookback_hours == 2160
    assert config.max_events == 5000


def test_configuration_is_immutable():
    config = AWSConfig()

    with pytest.raises(AttributeError):
        config.data_source = "aws"