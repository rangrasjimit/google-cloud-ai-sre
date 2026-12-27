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

# Data source to get project numbers
data "google_project" "projects" {
  for_each   = local.deploy_project_ids
  project_id = each.value
}

# 1. Assign roles for the CI/CD project
resource "google_project_iam_member" "cicd_project_roles" {
  for_each = toset(var.cicd_roles)

  project    = var.cicd_runner_project_id
  role       = each.value
  member     = "serviceAccount:${google_service_account.cicd_runner_sa.email}"
  depends_on = [google_project_service.cicd_services, google_project_service.deploy_project_services]
}

# 2. Assign deployment roles to cicd_runner_sa for Staging and Prod projects
resource "google_project_iam_member" "other_projects_roles" {
  for_each = {
    for pair in setproduct(keys(local.deploy_project_ids), var.cicd_sa_deployment_required_roles) :
    "${pair[0]}-${pair[1]}" => {
      project_id = local.deploy_project_ids[pair[0]]
      role       = pair[1]
    }
  }

  project    = each.value.project_id
  role       = each.value.role
  member     = "serviceAccount:${google_service_account.cicd_runner_sa.email}"
  depends_on = [google_project_service.cicd_services, google_project_service.deploy_project_services]
}

# 2b. Grant Agent Registry Editor to cicd_runner_sa for Pipeline 1 (skills-agent-registry.yml)
resource "google_project_iam_member" "cicd_agent_registry_editor" {
  for_each = local.deploy_project_ids

  project    = each.value
  role       = "roles/agentregistry.editor"
  member     = "serviceAccount:${google_service_account.cicd_runner_sa.email}"
  depends_on = [google_project_service.cicd_services, google_project_service.deploy_project_services]
}

# 2c. Grant Discovery Engine Editor to cicd_runner_sa for Pipeline 3 (register-gemini-enterprise.yml)
resource "google_project_iam_member" "cicd_discovery_engine_editor" {
  for_each = local.deploy_project_ids

  project    = each.value
  role       = "roles/discoveryengine.editor"
  member     = "serviceAccount:${google_service_account.cicd_runner_sa.email}"
  depends_on = [google_project_service.cicd_services, google_project_service.deploy_project_services]
}

# 3. Grant application SA least-privilege read-only SRE, MCP, telemetry, and secret roles
resource "google_project_iam_member" "app_sa_roles" {
  for_each = {
    for pair in setproduct(keys(local.deploy_project_ids), var.app_sa_roles) :
    join(",", pair) => {
      env     = pair[0]
      project = local.deploy_project_ids[pair[0]]
      role    = pair[1]
    }
  }

  project    = each.value.project
  role       = each.value.role
  member     = "serviceAccount:${google_service_account.app_sa[each.value.env].email}"
  depends_on = [google_project_service.cicd_services, google_project_service.deploy_project_services]
}

# 4. Grant Vertex AI service agent required permissions for Agent Runtime
resource "google_project_iam_member" "vertex_ai_sa_permissions" {
  for_each = {
    for pair in setproduct(keys(local.deploy_project_ids), var.app_sa_roles) :
    join(",", pair) => {
      env     = pair[0]
      project = local.deploy_project_ids[pair[0]]
      role    = pair[1]
    }
  }

  project    = each.value.project
  role       = each.value.role
  member     = google_project_service_identity.vertex_sa[each.value.env].member
  depends_on = [google_project_service.deploy_project_services]
}

# Special assignment: Allow the CI/CD SA to create tokens
resource "google_service_account_iam_member" "cicd_run_invoker_token_creator" {
  service_account_id = google_service_account.cicd_runner_sa.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:${google_service_account.cicd_runner_sa.email}"
  depends_on         = [google_project_service.cicd_services, google_project_service.deploy_project_services]
}

# Special assignment: Allow the CI/CD SA to impersonate itself for trigger creation
resource "google_service_account_iam_member" "cicd_run_invoker_account_user" {
  service_account_id = google_service_account.cicd_runner_sa.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${google_service_account.cicd_runner_sa.email}"
  depends_on         = [google_project_service.cicd_services, google_project_service.deploy_project_services]
}
