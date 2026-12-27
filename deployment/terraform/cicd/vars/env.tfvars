# Project name used for resource naming
project_name = "gcp-ai-sre-agent"

# Your Production Google Cloud project ID
prod_project_id = "your-production-project-id"

# Your Staging / Test Google Cloud project ID
staging_project_id = "your-staging-project-id"

# Your Google Cloud project ID hosting WIF and CI/CD runner resources
cicd_runner_project_id = "your-cicd-project-id"

# GitHub repository owner (username or organization)
repository_owner = "your-github-owner"

# GitHub repository name
repository_name = "google-cloud-ai-sre"

# The Google Cloud region used to deploy Vertex AI Agent Engine
region = "us-central1"

# Vertex AI Gemini model location (injected as GOOGLE_CLOUD_LOCATION)
model_location = "us-central1"

# Keep false for privacy-by-default telemetry (no unredacted prompt/completion upload)
enable_unredacted_completion_upload = false
