(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain } = V.causes;

  register({
    name_validation_unreachable: plain('refused', 'a name does not lead to the validation listener', 'Correct what the cause names, then test the profile and try again.', '#settings/dns', 'Open DNS providers'),
    dns_server_not_authoritative: plain('refused', 'the DNS server is not authoritative for the zone', 'Check the zone name of the DNS profile against the zone the server hosts, or set the zone override.', '#settings/dns', 'Open DNS providers'),
    dns_update_refused: plain('refused', 'the DNS server refused the update', 'Check the TSIG key name, algorithm and secret. Then check that the update policy lets this key add and delete TXT records at the exact _acme-challenge name.', '#settings/dns', 'Open DNS providers'),
    dns_tsig_key_rejected: { icon: 'key', short: 'the DNS server did not accept the TSIG key', step: V.causes.profileStep },
    dns_tsig_clock_skew: plain('clock', 'the DNS server rejected the time of the update', 'Check time synchronisation on this host and on the DNS server.'),
    dns_cname_missing: plain('refused', 'the challenge name is not delegated', 'Create the DNS record named in the facts, then try again.'),
    dns_account_missing: plain('key', 'the DNS profile has no account for this name', 'Add the account of that name to the credential.', '#settings/dns', 'Open DNS providers'),
    dns_provider_authentication_failed: { icon: 'key', short: 'DNS authentication failed', step: V.causes.profileStep },
    dns_provider_throttled: plain('clock', 'the DNS provider asked VERNIMP to wait', 'VERNIMP waits before trying again.'),
    dns_provider_unreachable: { icon: 'unreachable', short: 'the DNS provider did not answer', step: V.causes.profileStep },
    dns_provider_unavailable: { icon: 'refused', short: 'the DNS provider is unavailable',
      step: (c, ctx) => V.causes.profileStep(c, ctx) || { text: 'Check the provider service and network access.' } },
    dns_provider_response_invalid: plain('refused', 'the DNS provider returned an unusable record set', 'Check the provider service and zone settings.'),
    dns_provider_write_unknown: plain('clock', 'the DNS change was not confirmed', 'VERNIMP checks the TXT record set before trying again.'),
    dns_record_set_changed: plain('clock', 'the DNS record set changed during the update', 'VERNIMP reads the current values before trying again.'),
    dns_record_ownership_conflict: plain('refused', 'the TXT value and its marker do not match', 'Check the original zone and change history before removing anything.'),
    dns_record_change_rejected: plain('refused', 'the provider rejected the DNS change', 'Check the record set and zone settings.'),
    dns_worker_zone_refused: plain('refused', 'the worker refused the DNS zone', 'Check the worker’s local list of allowed zones.'),
    dns_worker_module_missing: plain('refused', 'the worker could not load DnsServer', 'Check that the DNS Server role and its PowerShell tools are installed.'),
    dns_worker_read_failed: plain('refused', 'the worker could not read the TXT record', 'Check that the selected worker hosts the zone.'),
  });
})();
