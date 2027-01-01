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

# Opt-in Terraform-managed GitHub Actions configuration for single-project mode.
# Configures WIF repository secrets, production repository variables, and the
# production environment so shared workflows deploy directly to production.
# Safe with GITHUB_TOKEN unset when manage_github_actions_config = false.

provider "github" {
  owner = var.manage_github_actions_config ? var.repository_owner : null
}

# -----------------------------------------------------------------------------
# GitHub Actions Repository Secrets (3)
# -----------------------------------------------------------------------------

resource "github_actions_secret" "wif_pool_id" {
  count           = var.manage_github_actions_config ? 1 : 0
  repository      = var.repository_name
  secret_name     = "WIF_POOL_ID"
  plaintext_value = one(google_iam_workload_identity_pool.github_pool[*].workload_identity_pool_id)

  lifecycle {
    precondition {
      condition     = var.enable_github_cicd && trimspace(var.repository_owner) != "" && trimspace(var.repository_name) != ""
      error_message = "manage_github_actions_config = true requires enable_github_cicd = true, plus non-empty repository_owner and repository_name."
    }
  }
}

resource "github_actions_secret" "wif_provider_id" {
  count           = var.manage_github_actions_config ? 1 : 0
  repository      = var.repository_name
  secret_name     = "WIF_PROVIDER_ID"
  plaintext_value = one(google_iam_workload_identity_pool_provider.github_provider[*].workload_identity_pool_provider_id)

  lifecycle {
    precondition {
      condition     = var.enable_github_cicd && trimspace(var.repository_owner) != "" && trimspace(var.repository_name) != ""
      error_message = "manage_github_actions_config = true requires enable_github_cicd = true, plus non-empty repository_owner and repository_name."
    }
  }
}

resource "github_actions_secret" "gcp_service_account" {
  count           = var.manage_github_actions_config ? 1 : 0
  repository      = var.repository_name
  secret_name     = "GCP_SERVICE_ACCOUNT"
  plaintext_value = one(google_service_account.cicd_runner_sa[*].email)

  lifecycle {
    precondition {
      condition     = var.enable_github_cicd && trimspace(var.repository_owner) != "" && trimspace(var.repository_name) != ""
      error_message = "manage_github_actions_config = true requires enable_github_cicd = true, plus non-empty repository_owner and repository_name."
    }
  }
}

# -----------------------------------------------------------------------------
# GitHub Actions Repository Variables (5)
# -----------------------------------------------------------------------------

resource "github_actions_variable" "gcp_project_number" {
  count         = var.manage_github_actions_config ? 1 : 0
  repository    = var.repository_name
  variable_name = "GCP_PROJECT_NUMBER"
  value         = data.google_project.project.number

  lifecycle {
    precondition {
      condition     = var.enable_github_cicd && trimspace(var.repository_owner) != "" && trimspace(var.repository_name) != ""
      error_message = "manage_github_actions_config = true requires enable_github_cicd = true, plus non-empty repository_owner and repository_name."
    }
  }
}

resource "github_actions_variable" "prod_project_id" {
  count         = var.manage_github_actions_config ? 1 : 0
  repository    = var.repository_name
  variable_name = "PROD_PROJECT_ID"
  value         = var.project_id

  lifecycle {
    precondition {
      condition     = var.enable_github_cicd && trimspace(var.repository_owner) != "" && trimspace(var.repository_name) != ""
      error_message = "manage_github_actions_config = true requires enable_github_cicd = true, plus non-empty repository_owner and repository_name."
    }
  }
}

resource "github_actions_variable" "app_service_account_prod" {
  count         = var.manage_github_actions_config ? 1 : 0
  repository    = var.repository_name
  variable_name = "APP_SERVICE_ACCOUNT_PROD"
  value         = google_service_account.app_sa.email

  lifecycle {
    precondition {
      condition     = var.enable_github_cicd && trimspace(var.repository_owner) != "" && trimspace(var.repository_name) != ""
      error_message = "manage_github_cicd = true requires enable_github_cicd = true, plus non-empty repository_owner and repository_name."
    }
  }
}

resource "github_actions_variable" "logs_bucket_name_prod" {
  count         = var.manage_github_actions_config ? 1 : 0
  repository    = var.repository_name
  variable_name = "LOGS_BUCKET_NAME_PROD"
  value         = google_storage_bucket.logs_data_bucket.name

  lifecycle {
    precondition {
      condition     = var.enable_github_cicd && trimspace(var.repository_owner) != "" && trimspace(var.repository_name) != ""
      error_message = "manage_github_actions_config = true requires enable_github_cicd = true, plus non-empty repository_owner and repository_name."
    }
  }
}

resource "github_actions_variable" "region" {
  count         = var.manage_github_actions_config ? 1 : 0
  repository    = var.repository_name
  variable_name = "REGION"
  value         = var.region

  lifecycle {
    precondition {
      condition     = var.enable_github_cicd && trimspace(var.repository_owner) != "" && trimspace(var.repository_name) != ""
      error_message = "manage_github_actions_config = true requires enable_github_cicd = true, plus non-empty repository_owner and repository_name."
    }
  }
}

# -----------------------------------------------------------------------------
# GitHub Repository Production Environment & Deployment Branch Policy (2)
# -----------------------------------------------------------------------------

resource "github_repository_environment" "production_environment" {
  count       = var.manage_github_actions_config ? 1 : 0
  repository  = var.repository_name
  environment = "production"

  deployment_branch_policy {
    protected_branches     = false
    custom_branch_policies = true
  }

  lifecycle {
    precondition {
      condition     = var.enable_github_cicd && trimspace(var.repository_owner) != "" && trimspace(var.repository_name) != ""
      error_message = "manage_github_actions_config = true requires enable_github_cicd = true, plus non-empty repository_owner and repository_name."
    }
  }
}

resource "github_repository_environment_deployment_policy" "production_main_branch" {
  count          = var.manage_github_actions_config ? 1 : 0
  repository     = var.repository_name
  environment    = one(github_repository_environment.production_environment[*].environment)
  branch_pattern = "main"

  lifecycle {
    precondition {
      condition     = var.enable_github_cicd && trimspace(var.repository_owner) != "" && trimspace(var.repository_name) != ""
      error_message = "manage_github_actions_config = true requires enable_github_cicd = true, plus non-empty repository_owner and repository_name."
    }
  }
}
