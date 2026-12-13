export const sampleRoutes = [
  "approvals",
];

export function shapes() {
  return [
    ["approvals", {}, '/api/v1/approvals'],
  ];
}

export function liveRoutes() {
  return [
    ['approvals', 'approvals'],
  ];
}
