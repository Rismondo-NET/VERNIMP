package store

// ReadingJobs are the kinds of the background checks, as an SQL list. They only
// read, their result is kept apart from the job, and no later work asks for an
// old one: finished runs may go, and a run that a stop interrupts is simply
// repeated. Every other kind of job is the record of a change. The list holds
// exactly the kinds that the server registers with Engine.RegisterObserver.
const ReadingJobs = `'monitor_probe','discovery_scan','discovery_ssh','discovery_ct_poll','read_adcs_crl'`
