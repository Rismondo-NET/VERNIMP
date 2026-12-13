export const sampleRoutes = [
  "overview",
];

export function shapes() {
  return [
    ["session", {}, '/api/v1/session'],
    ["health", {}, '/api/v1/health'],
  ];
}

export function liveRoutes() {
  return [
    ['overview', 'overview'],
  ];
}
