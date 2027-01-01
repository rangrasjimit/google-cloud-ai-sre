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

output "app_service_account_email" {
  description = "Application service account email"
  value       = google_service_account.app_sa.email
}

output "logs_bucket_name" {
  description = "Logs storage bucket name"
  value       = google_storage_bucket.logs_data_bucket.name
}

output "runtime_config_secret_name" {
  description = "Secret Manager resource name for runtime agent configuration"
  value       = google_secret_manager_secret.sre_agent_runtime_config.name
}

# GitHub Actions CI/CD outputs (GCP_PROJECT_NUMBER, WIF_POOL_ID, WIF_PROVIDER_ID,
# GCP_SERVICE_ACCOUNT, PROD_PROJECT_ID, APP_SERVICE_ACCOUNT_PROD,
# LOGS_BUCKET_NAME_PROD, REGION, and github_actions_config) are defined in wif.tf.
