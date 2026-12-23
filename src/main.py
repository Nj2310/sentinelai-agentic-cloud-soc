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
from src.agents.investigation_scope import load_application_scope
from src.agents.tenant_context import TenantAuthorizationError


def main():
    """Launch the SentinelAI unified SOC pipeline."""

    try:

        config = load_aws_config()
        mode, context = load_application_scope()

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

        elif context is not None:
            print("Mode: Tenant-scoped synthetic investigation")
            print(f"Tenant: {context.tenant_id}")
            print("Investigation Policy: Controlled Read-Only")

        else:

            print("Mode: Local SOC Investigation")
            print("Data Source: Synthetic AWS CloudTrail Logs")
            print("Investigation Policy: Controlled Read-Only")

        print("=" * 60)

        scope_kwargs = (
            {"execution_mode": mode, "tenant_context": context}
            if context is not None else {}
        )
        results = run_soc_pipeline(config=config, **scope_kwargs)

    except (
        AWSConfigurationError,
        CloudTrailIngestionError,
        CloudTrailParsingError,
        IAMParsingError,
        TenantAuthorizationError,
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

    if context is not None:
        print("\nTenant artifacts are stored in tenant-specific directories.")
        print("Dashboard tenant selection will be integrated separately.")
    else:
        print("\nTo view the SOC dashboard, run:")
        print("python -m streamlit run dashboard/app.py")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())