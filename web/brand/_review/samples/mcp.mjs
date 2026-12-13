export function shapes() {
  return [
    ["mcpSettings", {}, '/api/v1/settings/mcp'],
    ["mcpTokens", {}, '/api/v1/mcp/tokens'],
  ];
}

export function liveRoutes() {
  return [
    ['settings-mcp', 'settings/mcp'],
  ];
}
