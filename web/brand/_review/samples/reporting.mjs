export const sampleRoutes = [
  "history",
  "reports",
];

export function shapes() {
  return [
    ["audit", {}, '/api/v1/audit'],
    ["auditVerify", {}, '/api/v1/audit/verify'],
  ];
}

export function liveRoutes() {
  return [
    ['history', 'history'],
    ['reports', 'reports'],
  ];
}
