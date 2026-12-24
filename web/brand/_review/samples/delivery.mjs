export const sampleRoutes = [
  "certificates",
  "certificates/crt_fw",
  "systems",
  "agents",
  "secure",
  "consumers/cns_fw",
  "consumers/cns_vpn",
  "deployments",
  "deployments/dep_vpn2",
  "jobs",
  "jobs/job_dep_vpn2",
  "alerts",
  "certificates/crt_prod",
];

export function shapes({ certificateId, consumerId, deploymentsNow, jobsNow, production }) {
  return [
    ["certificates", {}, '/api/v1/certificates'],
    ["reportCertificates", {}, '/api/v1/certificates?include=binding_ids'],
    ["certificate", { id: 'crt_fw' }, `/api/v1/certificates/${certificateId}`],
    ["systems", {}, '/api/v1/systems'],
    ["consumers", {}, '/api/v1/consumers'],
    ["consumer", { id: 'cns_fw' }, `/api/v1/consumers/${consumerId}`],
    ["deployments", {}, '/api/v1/deployments'],
    ["deployment", { id: 'dep_vpn2' }, `/api/v1/deployments/${deploymentsNow[0].id}`],
    ["jobs", {}, '/api/v1/jobs'],
    ["job", { id: 'job_dep_fw3' }, `/api/v1/jobs/${jobsNow.find((j) => j.kind === 'deploy').id}`],
    ["alerts", {}, '/api/v1/alerts'],
    ["incidents", {}, '/api/v1/incidents'],
    ["finishedJobs", {}, '/api/v1/jobs?finished=automatic&since=2020-01-01T00:00:00Z'],
    ["dnsPlan", { id: 'crt_fw' }, `/api/v1/certificates/${production.prodCertId}/dns-plan`],
  ];
}

export function liveRoutes({ certificateId, consumerId, connectionId, deploymentsNow, jobsNow, production }) {
  return [
    ['certificates', 'certificates'],
    ['certificate', `certificates/${certificateId}`],
    ['certificate-new', 'certificates/new'],
    ['systems', 'systems'],
    ['agents', 'agents'],
    ['system', `consumers/${consumerId}`],
    ['secure', 'secure'],
    ['secure-system', `secure/system/${connectionId}`],
    ['binding-new', `consumers/${consumerId}/bind?requested=web_ui`],
    ['deployments', 'deployments'],
    ['deployment', `deployments/${deploymentsNow[0].id}`],
    ['jobs', 'jobs'],
    ['incidents', 'incidents'],
    ['finishedJobs', 'jobs?finished=automatic&since=2020-01-01T00:00:00Z'],
    ['job', `jobs/${jobsNow[0].id}`],
    ['alerts', 'alerts'],
    ['certificate-production', `certificates/${production.prodCertId}`],
    ['system-production', `consumers/${production.prodConsumerId}`],
  ];
}
