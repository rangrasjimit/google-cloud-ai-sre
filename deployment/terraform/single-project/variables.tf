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

variable "project_id" {
  type        = string
  description = "Google Cloud Project ID for resource deployment."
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

variable "telemetry_logs_filter" {
  type        = string
  description = "Log Sink filter for capturing telemetry data. Captures logs with the `traceloop.association.properties.log_type` attribute set to `tracing`."
  default     = "labels.service_name=\"gcp-ai-sre-agent\" labels.type=\"agent_telemetry\""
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

variable "enable_github_cicd" {
  type        = bool
  description = "Opt-in flag enabling GitHub Actions OIDC Workload Identity Federation, the CI/CD runner service account and its 7 least-privilege roles, and the 3 CI/CD APIs. Disabled by default for zero-friction local/non-CI usage."
  default     = false
}

variable "manage_github_actions_config" {
  type        = bool
  description = "Opt-in flag enabling Terraform-managed GitHub Actions Secrets, Variables, and the production Environment using GITHUB_TOKEN. Requires enable_github_cicd = true. Disabled by default so users can copy values from terraform output without supplying a GitHub PAT."
  default     = false
}

variable "repository_owner" {
  type        = string
  description = "GitHub repository owner (username or organization) allowed to authenticate via Workload Identity Federation. Required when enable_github_cicd = true."
  default     = ""

  validation {
    condition     = var.repository_owner == "" || can(regex("^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,37}[A-Za-z0-9])?$", var.repository_owner))
    error_message = "repository_owner must be empty or a valid GitHub username/organization (alphanumeric, hyphens, or underscores; 1-39 characters; starting and ending with an alphanumeric character)."
  }
}

variable "repository_name" {
  type        = string
  description = "GitHub repository name allowed to authenticate via Workload Identity Federation. Required when enable_github_cicd = true."
  default     = ""

  validation {
    condition     = var.repository_name == "" || can(regex("^[A-Za-z0-9._-]{1,100}$", var.repository_name))
    error_message = "repository_name must be empty or a valid GitHub repository name (alphanumeric, dots, hyphens, or underscores; 1-100 characters)."
  }
}

variable "cicd_runner_sa_roles" {
  type        = list(string)
  description = "Least-privilege CI/CD runner roles assigned to cicd_runner_sa on var.project_id when enable_github_cicd = true."
  default = [
    "roles/aiplatform.user",
    "roles/iam.serviceAccountUser",
    "roles/storage.objectAdmin",
    "roles/artifactregistry.writer",
    "roles/cloudbuild.builds.builder",
    "roles/agentregistry.editor",
    "roles/discoveryengine.editor",
  ]
}
