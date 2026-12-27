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

# Secret container for runtime agent configuration (values are populated out-of-band;
# zero secret payloads are stored in Terraform state or source control).
resource "google_secret_manager_secret" "sre_agent_runtime_config" {
  project   = var.project_id
  secret_id = var.runtime_config_secret_id

  labels = {
    application = var.project_name
    managed_by  = "terraform"
  }

  replication {
    auto {}
  }

  depends_on = [google_project_service.services]
}

resource "google_secret_manager_secret_iam_member" "app_sa_runtime_config_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.sre_agent_runtime_config.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.app_sa.email}"
}

resource "google_secret_manager_secret_iam_member" "vertex_sa_runtime_config_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.sre_agent_runtime_config.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_project_service_identity.vertex_sa.member
}
