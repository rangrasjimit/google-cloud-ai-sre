# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

variable "project_name" {
  type        = string
  description = "Project name used as a base for resource naming"
  default     = "gcp-ai-sre-agent"
}

variable "prod_project_id" {
  type        = string
  description = "**Production** Google Cloud Project ID for resource deployment."
}

variable "staging_project_id" {
  type        = string
  description = "**Staging** Google Cloud Project ID for resource deployment."
}

variable "cicd_runner_project_id" {
  type        = string
  description = "Google Cloud Project ID where CI/CD pipelines will execute."
}

variable "region" {
  type        = string
  description = "Google Cloud region for resource deployment."
  default     = "us-central1"
}

variable "model_location" {
  type        = string
  description = "Vertex AI Gemini model location injected as GOOGLE_CLOUD_LOCATION."
  default     = "us-central1"
}

variable "enable_unredacted_completion_upload" {
  type        = bool
  description = "Opt-in flag to enable OTEL_INSTRUMENTATION_GENAI_COMPLETION_HOOK=upload to GCS. Disabled by default to preserve privacy-by-default telemetry."
  default     = false
}

variable "runtime_config_secret_id" {
  type        = string
  description = "Secret Manager secret ID holding runtime configuration for the AI SRE agent (values are provisioned out-of-band, never in Terraform)."
  default     = "sre-agent-runtime-config"
}

variable "host_connection_name" {
  description = "Name of the host connection to create in Cloud Build"
  type        = string
  default     = "gcp-ai-sre-agent-github-connection"
}

variable "repository_name" {
  description = "Name of the GitHub repository connected to CI/CD"
  type        = string
}

variable "app_sa_roles" {
  description = "Least-privilege read-only SRE, MCP, telemetry, and Secret Manager roles assigned to the application service account."
  type        = list(string)
  default = [
    "roles/aiplatform.user",
    "roles/logging.logWriter",
    "roles/cloudtrace.agent",
    "roles/storage.objectUser",
    "roles/serviceusage.serviceUsageConsumer",
    "roles/secretmanager.secretAccessor",
    "roles/mcp.toolUser",
    "roles/monitoring.viewer",
    "roles/logging.viewer",
    "roles/run.viewer",
    "roles/container.viewer",
    "roles/gkehub.viewer",
    "roles/compute.viewer",
    "roles/pubsub.viewer",
    "roles/cloudsql.viewer",
    "roles/cloudsupport.techSupportViewer",
  ]
}

variable "cicd_roles" {
  description = "List of roles to assign to the CI/CD runner service account in the CI/CD project"
  type        = list(string)
  default = [
    "roles/storage.objectAdmin",
    "roles/aiplatform.user",
    "roles/logging.logWriter",
    "roles/cloudtrace.agent",
    "roles/artifactregistry.writer",
    "roles/cloudbuild.builds.builder",
  ]
}

variable "cicd_sa_deployment_required_roles" {
  description = "List of deployment roles to assign to the CI/CD runner service account in the Staging and Prod projects."
  type        = list(string)
  default = [
    "roles/iam.serviceAccountUser",
    "roles/aiplatform.user",
    "roles/storage.objectAdmin",
  ]
}

variable "repository_owner" {
  description = "Owner of the Git repository - username or organization"
  type        = string
}

variable "create_repository" {
  description = "Flag indicating whether to create a new Git repository"
  type        = bool
  default     = false
}
