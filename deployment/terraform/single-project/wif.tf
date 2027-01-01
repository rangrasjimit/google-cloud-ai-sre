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

# Opt-in GitHub Actions CI/CD runner service account and keyless OIDC Workload
# Identity Federation (reuses data.google_project.project declared in iam.tf).

resource "google_service_account" "cicd_runner_sa" {
  count        = var.enable_github_cicd ? 1 : 0
  account_id   = "${var.project_name}-cb"
  display_name = "${var.project_name} CI/CD Runner SA"
  project      = var.project_id

  lifecycle {
    precondition {
      condition     = trimspace(var.repository_owner) != "" && trimspace(var.repository_name) != ""
      error_message = "enable_github_cicd = true requires non-empty repository_owner and repository_name."
    }
  }

  depends_on = [google_project_service.services, google_project_service.cicd_services]
}

resource "google_project_iam_member" "cicd_runner_sa_roles" {
  for_each   = var.enable_github_cicd ? toset(var.cicd_runner_sa_roles) : toset([])
  project    = var.project_id
  role       = each.value
  member     = "serviceAccount:${one(google_service_account.cicd_runner_sa[*].email)}"
  depends_on = [google_project_service.services, google_project_service.cicd_services]
}

resource "google_iam_workload_identity_pool" "github_pool" {
  count                     = var.enable_github_cicd ? 1 : 0
  workload_identity_pool_id = "${var.project_name}-pool"
  project                   = var.project_id
  display_name              = "GitHub Actions Pool"

  lifecycle {
    precondition {
      condition     = trimspace(var.repository_owner) != "" && trimspace(var.repository_name) != ""
      error_message = "enable_github_cicd = true requires non-empty repository_owner and repository_name."
    }
  }

  depends_on = [google_project_service.services, google_project_service.cicd_services]
}

resource "google_iam_workload_identity_pool_provider" "github_provider" {
  count                              = var.enable_github_cicd ? 1 : 0
  workload_identity_pool_provider_id = "${var.project_name}-oidc"
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github_pool[0].workload_identity_pool_id
  display_name                       = "GitHub OIDC Provider"

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }

  attribute_mapping = {
    "google.subject"             = "assertion.sub"
    "attribute.repository"       = "assertion.repository"
    "attribute.repository_owner" = "assertion.repository_owner"
  }

  attribute_condition = "attribute.repository == '${var.repository_owner}/${var.repository_name}'"

  lifecycle {
    precondition {
      condition     = trimspace(var.repository_owner) != "" && trimspace(var.repository_name) != ""
      error_message = "enable_github_cicd = true requires non-empty repository_owner and repository_name."
    }
  }

  depends_on = [google_project_service.services, google_project_service.cicd_services]
}

resource "google_service_account_iam_member" "github_oidc_access" {
  count              = var.enable_github_cicd ? 1 : 0
  service_account_id = google_service_account.cicd_runner_sa[0].name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/projects/${data.google_project.project.number}/locations/global/workloadIdentityPools/${google_iam_workload_identity_pool.github_pool[0].workload_identity_pool_id}/attribute.repository/${var.repository_owner}/${var.repository_name}"
  depends_on         = [google_project_service.services, google_project_service.cicd_services]
}

resource "google_service_account_iam_member" "github_sa_impersonation" {
  count              = var.enable_github_cicd ? 1 : 0
  service_account_id = google_service_account.cicd_runner_sa[0].name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "principalSet://iam.googleapis.com/projects/${data.google_project.project.number}/locations/global/workloadIdentityPools/${google_iam_workload_identity_pool.github_pool[0].workload_identity_pool_id}/attribute.repository/${var.repository_owner}/${var.repository_name}"
  depends_on         = [google_project_service.services, google_project_service.cicd_services]
}

# -----------------------------------------------------------------------------
# GitHub Actions Configuration Outputs
# Non-sensitive so users can copy values manually when manage_github_actions_config = false
# -----------------------------------------------------------------------------

output "GCP_PROJECT_NUMBER" {
  description = "Google Cloud project number (configure as GitHub Actions Repository Variable vars.GCP_PROJECT_NUMBER)."
  value       = data.google_project.project.number
}

output "WIF_POOL_ID" {
  description = "Workload Identity Pool ID (configure as GitHub Actions Repository Secret secrets.WIF_POOL_ID)."
  value       = var.enable_github_cicd ? google_iam_workload_identity_pool.github_pool[0].workload_identity_pool_id : null
}

output "WIF_PROVIDER_ID" {
  description = "Workload Identity Pool Provider ID (configure as GitHub Actions Repository Secret secrets.WIF_PROVIDER_ID)."
  value       = var.enable_github_cicd ? google_iam_workload_identity_pool_provider.github_provider[0].workload_identity_pool_provider_id : null
}

output "GCP_SERVICE_ACCOUNT" {
  description = "CI/CD runner service account email (configure as GitHub Actions Repository Secret secrets.GCP_SERVICE_ACCOUNT)."
  value       = var.enable_github_cicd ? google_service_account.cicd_runner_sa[0].email : null
}

output "PROD_PROJECT_ID" {
  description = "Target Google Cloud project ID for single-project production deployments (configure as GitHub Actions Repository Variable vars.PROD_PROJECT_ID)."
  value       = var.project_id
}

output "APP_SERVICE_ACCOUNT_PROD" {
  description = "Application service account email for production runtime (configure as GitHub Actions Repository Variable vars.APP_SERVICE_ACCOUNT_PROD)."
  value       = google_service_account.app_sa.email
}

output "LOGS_BUCKET_NAME_PROD" {
  description = "GCS telemetry logs bucket name for production runtime (configure as GitHub Actions Repository Variable vars.LOGS_BUCKET_NAME_PROD)."
  value       = google_storage_bucket.logs_data_bucket.name
}

output "REGION" {
  description = "Google Cloud deployment region (configure as GitHub Actions Repository Variable vars.REGION)."
  value       = var.region
}

output "github_actions_config" {
  description = "Composite map of GitHub Actions Repository Secrets and Variables required for single-project production deployments."
  value = {
    secrets = {
      WIF_POOL_ID         = var.enable_github_cicd ? google_iam_workload_identity_pool.github_pool[0].workload_identity_pool_id : null
      WIF_PROVIDER_ID     = var.enable_github_cicd ? google_iam_workload_identity_pool_provider.github_provider[0].workload_identity_pool_provider_id : null
      GCP_SERVICE_ACCOUNT = var.enable_github_cicd ? google_service_account.cicd_runner_sa[0].email : null
    }
    variables = {
      GCP_PROJECT_NUMBER       = data.google_project.project.number
      PROD_PROJECT_ID          = var.project_id
      APP_SERVICE_ACCOUNT_PROD = google_service_account.app_sa.email
      LOGS_BUCKET_NAME_PROD    = google_storage_bucket.logs_data_bucket.name
      REGION                   = var.region
    }
  }
}
