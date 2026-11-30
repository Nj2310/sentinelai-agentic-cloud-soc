"""
SentinelAI - Application Entry Point
"""

from src.aws_config import (
    AWSConfigurationError,
    load_aws_config,
)

from src.cloudtrail_ingestion import CloudTrailIngestionError
from src.cloudtrail_parser import CloudTrailParsingError
from src.iam_parser import IAMParsingError
from src.soc_pipeline import run_soc_pipeline


def main():
    """Launch the SentinelAI unified SOC pipeline."""

    try:

        config = load_aws_config()

        print("=" * 60)
        print("SentinelAI - Agentic AI Cloud Security Operations")
        print("=" * 60)

        if config.aws_enabled:

            print("Mode: AWS CloudTrail Ingestion")
            print("Data Source: Live AWS CloudTrail Logs")
            print(f"AWS Region: {config.region}")
            print(f"Lookback Hours: {config.lookback_hours}")
            print(f"Maximum Events: {config.max_events}")
            print("Investigation Policy: Manual Review Only")

        else:

            print("Mode: Local SOC Investigation")
            print("Data Source: Synthetic AWS CloudTrail Logs")
            print("Investigation Policy: Controlled Read-Only")

        print("=" * 60)

        results = run_soc_pipeline(
            config=config,
        )

    except (
        AWSConfigurationError,
        CloudTrailIngestionError,
        CloudTrailParsingError,
        IAMParsingError,
    ) as error:

        print("\nSOC pipeline execution failed.")
        print(f"Error type: {type(error).__name__}")
        print("No automatic fallback to synthetic data.")
        print(
            "Any existing dashboard snapshot may "
            "represent a previous successful run."
        )

        return 1

    print("\nSOC pipeline execution finished.")
    print(f"Run ID: {results['run_id']}")
    print(f"Data source: {results['data_source']}")

    print(
        f"Total alerts: "
        f"{results['summary']['total_alerts']}"
    )

    print("\nTo view the SOC dashboard, run:")
    print("python -m streamlit run dashboard/app.py")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())