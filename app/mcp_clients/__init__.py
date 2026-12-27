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

"""Google Cloud MCP clients (Developer Knowledge & Cloud Monitoring)."""

from app.mcp_clients.base import (
    MCP_PROTOCOL_VERSION,
    HttpAuditHook,
    McpToolError,
    StreamableHttpMcpClient,
    build_adk_mcp_toolset,
    clear_http_audit_hooks,
    get_default_mcp_transport,
    notify_http_audit_hooks,
    register_http_audit_hook,
    set_default_mcp_transport,
    unregister_http_audit_hook,
)
from app.mcp_clients.cloud_monitoring import (
    CLOUD_MONITORING_MCP_SCOPES,
    CloudMonitoringMcpClient,
)
from app.mcp_clients.developer_knowledge import (
    DEVELOPER_KNOWLEDGE_MCP_SCOPES,
    DeveloperKnowledgeMcpClient,
)

__all__ = [
    "CLOUD_MONITORING_MCP_SCOPES",
    "DEVELOPER_KNOWLEDGE_MCP_SCOPES",
    "MCP_PROTOCOL_VERSION",
    "CloudMonitoringMcpClient",
    "DeveloperKnowledgeMcpClient",
    "HttpAuditHook",
    "McpToolError",
    "StreamableHttpMcpClient",
    "build_adk_mcp_toolset",
    "clear_http_audit_hooks",
    "get_default_mcp_transport",
    "notify_http_audit_hooks",
    "register_http_audit_hook",
    "set_default_mcp_transport",
    "unregister_http_audit_hook",
]
