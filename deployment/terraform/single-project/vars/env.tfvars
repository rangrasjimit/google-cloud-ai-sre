# Project name used for resource naming
project_name = "gcp-ai-sre-agent"

# Your Google Cloud project ID
project_id = "your-gcp-project-id"

# The Google Cloud region used to deploy Vertex AI Agent Engine
region = "us-central1"

# Vertex AI Gemini model location (injected as GOOGLE_CLOUD_LOCATION)
model_location = "us-central1"

# Keep false for privacy-by-default telemetry (no unredacted prompt/completion upload)
enable_unredacted_completion_upload = false

# -----------------------------------------------------------------------------
# Optional: GitHub Actions Keyless OIDC CI/CD (Opt-In — disabled by default)
# -----------------------------------------------------------------------------
# Set enable_github_cicd = true to create the CI/CD runner SA (<project_name>-cb),
# 7 least-privilege roles, GitHub OIDC WIF pool/provider restricted to your repo,
# and the 3 CI/CD APIs (iamcredentials, sts, artifactregistry).
#
# enable_github_cicd = true
# repository_owner   = "your-github-username-or-org"
# repository_name    = "google-cloud-ai-sre"
#
# Set manage_github_actions_config = true (requires GITHUB_TOKEN env var and
# enable_github_cicd = true) to let Terraform write GitHub Actions Secrets,
# Variables, and the production Environment automatically. Leave false to copy
# values manually from `terraform output`.
#
# manage_github_actions_config = false
