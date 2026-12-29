# SentinelAI CI Security Design

## Purpose

Automate regression testing, dependency vulnerability detection,
secret detection and CI configuration verification.

## Workflow

Workflow: `.github/workflows/security-ci.yml`

Triggers:

- Push to main.
- Pull requests targeting main.
- Manual workflow dispatch.

## CI Jobs

### Regression Tests

- Ubuntu and Windows runners.
- Python 3.13.
- Dependency installation and compatibility checks.
- Python syntax compilation.
- Full automated regression suite.
- Synthetic evidence and local-provider configuration.

### Dependency Audit

- pip-audit in an isolated scanner environment.
- Inspection of installed application dependencies.
- Vulnerability findings fail the audit gate.
- No vulnerability suppression or automatic package modification.

### Secret Scanning

- Gitleaks 8.30.1.
- SHA-256 verification of the downloaded binary.
- Git history and source directory scanning.
- Fully redacted findings.
- Verification that history scanning processed commits.

## Security Controls

- Read-only default workflow permissions.
- Full commit SHA pinning for GitHub Actions.
- Checkout credentials are not persisted.
- Bounded job execution time.
- No cloud credentials required by the configured jobs.
- CI configuration regression and adversarial testing.

## Local Verification

- 31 CI security tests passed.
- 779 total regression tests passed.
- Dependency compatibility checks passed.
- Clean and synthetic secret scanner controls passed.
- History and candidate source scans reported no findings.

## Remote CI Verification

- Workflow run: 52430461639.
- Verified commit: 83224ad.
- Windows regression job passed.
- Ubuntu regression job passed.
- Secret detection job passed.
- Dependency vulnerability audit detected CVE-2026-137940.
- Overall workflow failed as intended for the unresolved finding.

The initial regression failures were resolved by replacing
untracked CSV dependencies with generated synthetic test fixtures.

## Outstanding Dependency Finding

The local dependency audit identified:

- Package: Pillow 13.0.0.
- Vulnerability: CVE-2026-137940.
- Dependency relationship: Streamlit transitive dependency.

No direct Pillow image-processing usage was identified during
the initial source inspection. This does not establish that
the vulnerable code is unreachable.

The dependency audit must continue to report the finding until
a verified remediation is available.

Reference:

https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9

## Limitations

- This is continuous integration, not automated deployment.
- Required branch protection rules have not been verified.
- CI configuration tests are not an independent security boundary.
- Top-level dependency pins are not a complete hash-locked environment.
- Secret scanners cannot guarantee the absence of every secret.
- Vulnerability databases may be incomplete.
- Remote runner execution requires independent verification.
- Production authentication and infrastructure isolation are outside
  the scope of this CI implementation.
- Live AWS and cloud model calls are not validated by this workflow.
