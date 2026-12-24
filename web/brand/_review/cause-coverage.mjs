import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Finding 3: every code the server can send in the cause package has words in the console, and a cause block
 * never prints an object as text.
 */
export async function causeCoverage(c) {
  const { page, check, root } = c;
  const catalog = join(root, 'internal', 'cause');
  const codes = readdirSync(catalog).sort().filter((name) => name.endsWith('.go') && !name.endsWith('_test.go')).flatMap((name) => {
    const source = readFileSync(join(catalog, name), 'utf8');
    const declarations = source.matchAll(/^const[\t ]+(\([\s\S]*?^\)|[^\r\n]+)/gm);
    return [...declarations].flatMap(([, declaration]) =>
      [...declaration.matchAll(/^[\t ]*[A-Z][A-Za-z0-9]*(?:[\t ]+string)?[\t ]*=[\t ]*(["`])([a-z0-9_]+)\1[\t ]*(?:\/\/.*)?\r?$/gm)].map((m) => m[2]));
  });
  check('causes: the server source lists its cause codes', codes.length > 30, `${codes.length} found`);
  const missing = await page.eval(`${JSON.stringify(codes)}.filter((code) => !Vernimp.causes.known(code))`);
  check(`causes: the console has words for every one of the ${codes.length} cause codes`, missing.length === 0, `no words for: ${missing.join(', ')}`);
  const raw = await page.eval(`(() => {
    const bad = [];
    for (const code of ${JSON.stringify(codes)}) {
      const holder = document.createElement('div');
      Vernimp.ui.put(holder, Vernimp.causes.block({ code, summary: 'Server sentence.', severity: 'warning', evidence: { host: 'h.example.test', nested: { a: 1 }, list: [{ b: 2 }], seen: '2026-01-02T03:04:05Z' } }, {}));
      const text = holder.textContent;
      if (/\\[object|undefined|\\[Object|null\\b/.test(text) || /\\d{4}-\\d{2}-\\d{2}T\\d{2}:/.test(text)) bad.push(code + ': ' + text.slice(0, 120));
    }
    return bad;
  })()`);
  check('causes: no block prints an object, undefined, null or a raw ISO time, whatever evidence it holds', raw.length === 0, raw.slice(0, 3).join(' | '));
  const retry = await page.eval(`(() => {
    const V = Vernimp;
    const cause = (code, evidence = {}) => ({ code, evidence, summary: 'Check the host.' });
    const clear = cause('binding_clear_requires_operator');
    const stale = cause('binding_previous_mismatch');
    const job = (cause) => ({
      id: 'job_worker_test', kind: 'rollback', subjectType: 'deployment', subjectId: 'dep_worker_test',
      state: 'needs_attention', steps: [], names: new Map(), cause,
      delivery: { mode: 'deploy', deployment: deployment(cause) },
    });
    const deployment = (failure) => ({
      id: 'dep_worker_test', certificateId: 'crt_worker_test', consumerId: 'cns_worker_test',
      certificateName: 'Test certificate', consumerName: 'Test host', versionNumber: 1, mode: 'deploy',
      state: 'needs_attention', stage: 'imported', jobId: 'job_worker_test',
      bindings: [], endpoints: [], observations: [], versions: [], failure,
    });
    const has = (view, data, action) => {
      const holder = document.createElement('div');
      V.ui.put(holder, V.views[view].render(data));
      return !!holder.querySelector('[data-action="' + action + '"]');
    };
    const wrapped = cause('worker_bind_written_with_side_effect', { hostReason: clear.code });
    const failedRollback = cause('rollback_failed', { rollbackCode: clear.code });
    const superseded = { ...deployment(stale), bindings: [{ bindingId: 'bnd_worker_test', binding: 'IIS', supersededBy: 'dep_newer' }] };
    const readBack = cause('delivery_outcome_unknown', {
      deliveryCode: 'approval_missing',
      deliveryEvidence: {
        readBackCode: 'worker_bind_written_with_side_effect',
        readBackEvidence: { hostDetail: 'binding_iis_not_applied' },
      },
    });
    readBack.summary = 'The result of the change on the system is unknown. Automatic rollback was held back.';
    const holder = document.createElement('div');
    V.ui.put(holder, V.causes.block(readBack));
    const jobHolder = document.createElement('div');
    V.ui.put(jobHolder, V.views.job.render({
      ...job(cause('approval_missing')),
      steps: [{ name: 'bind', state: 'waiting', outcome: 'observed' }],
    }));
    const queuedWords = (state) => {
      const row = document.createElement('div');
      V.ui.put(row, V.views.job.render({ ...job(cause('device_unreachable')), state }));
      return row.textContent.includes('It is tried again by itself.');
    };
    const queuedDeliveryWords = (state) => {
      const row = document.createElement('div');
      const unreachable = cause('device_unreachable');
      const d = { ...deployment(unreachable), state: state === 'queued' ? 'pending' : state };
      V.ui.put(row, V.pieces.deliveryBody(d, { job: { ...job(unreachable), error: unreachable.summary, state } }));
      return row.textContent.includes('It is tried again by itself.');
    };
    const rollbackHolder = document.createElement('div');
    V.ui.put(rollbackHolder, V.causes.block(cause('rollback_outcome_unknown', { jobId: 'job_rollback_test' })));
    const recoveryHolder = document.createElement('div');
    V.ui.put(recoveryHolder, V.causes.block(cause('binding_prior_upload_unresolved', { job: 'job_old_delivery', recoveryStopped: true })));
    const heldHolder = document.createElement('div');
    V.ui.put(heldHolder, V.causes.block({
      code: 'binding_upload_read_back_pending', summary: 'The application has not shown the selected certificate.',
      evidence: { automaticRollbackHeld: true },
    }));
    const entraHolder = document.createElement('div');
    V.ui.put(entraHolder, V.causes.block({
      code: 'delivery_outcome_unknown', summary: 'The upload outcome is unknown.',
      evidence: { canConfirmUploadNotApplied: true },
    }));
    const pendingEntraHolder = document.createElement('div');
    V.ui.put(pendingEntraHolder, V.causes.block({
      code: 'binding_upload_read_back_pending', summary: 'The application has not shown the selected certificate.',
      evidence: { canConfirmUploadNotApplied: true },
    }));
    const parkedUpload = {
      ...deployment(readBack), actions: { checkUpload: { allowed: true }, rollback: { allowed: true } },
      bindings: [{ bindingId: 'bnd_entra', binding: 'Application Proxy', state: 'binding' }],
    };
    return {
      queuedDeliveryWords: queuedDeliveryWords('queued'),
      parkedDeliveryWords: queuedDeliveryWords('needs_attention'),
      rollbackLink: !!rollbackHolder.querySelector('a[href="#jobs/job_rollback_test"]'),
      recoveryLink: recoveryHolder.querySelector('a[href="#jobs/job_old_delivery"]')?.textContent,
      recoveryRetry: has('job', { ...job(readBack), kind: 'read_back_delivery' }, 'retry-job'),
      heldText: heldHolder.textContent,
      entraText: entraHolder.textContent,
      pendingEntraText: pendingEntraHolder.textContent,
      checkUpload: has('deployment', parkedUpload, 'check-parked-upload'),
      parkedUploadRollback: has('deployment', parkedUpload, 'rollback-delivery'),
      queuedRetryWords: queuedWords('queued'),
      parkedRetryWords: queuedWords('needs_attention'),
      unknownText: holder.textContent,
      observedStep: jobHolder.textContent.includes('Read back from the system'),
      clearJob: has('job', job(clear), 'retry-job'),
      wrappedJob: has('job', job(wrapped), 'retry-job'),
      wrappedDeployment: has('deployment', deployment(failedRollback), 'retry-delivery'),
      clearDelivery: has('deployment', deployment(clear), 'retry-delivery'),
      staleJob: has('job', job(stale), 'retry-job'),
      staleDelivery: has('deployment', deployment(stale), 'retry-delivery'),
      supersededDelivery: has('deployment', superseded, 'retry-delivery'),
      clearBinding: V.model.nextStep({deployment: deployment(clear)}).kind,
      detailLabel: V.causes.facts(cause('worker_bind_not_completed', {hostDetail: 'System.UnauthorizedAccessException'}))[0]?.[0],
    };
  })()`);
  check('causes: manual-only IIS rollback has no Retry on the job, delivery or binding', !retry.clearJob && !retry.wrappedJob && !retry.wrappedDeployment && !retry.clearDelivery && retry.clearBinding === 'review', JSON.stringify(retry));
  check('causes: a previous-selection mismatch still offers Retry after the operator checks the host', retry.staleJob && retry.staleDelivery, JSON.stringify(retry));
  check('causes: a superseded binding suppresses delivery Retry even with a retryable failure', !retry.supersededDelivery, JSON.stringify(retry));
  check('causes: exception types use a neutral label', retry.detailLabel === 'Detail from the computer', retry.detailLabel);
  // The host's detail is a known cause: it is said in words, never as its code.
  check('causes: an unknown delivery outcome explains held rollback, names both actions and shows read-back evidence in words',
    ['Automatic rollback was held back', 'Retry delivery', 'Roll back delivery', 'Read-back reported', 'IIS and HTTP.sys did not confirm the certificate selection']
      .every((text) => retry.unknownText.includes(text)) && !retry.unknownText.includes('binding_iis_not_applied'), retry.unknownText);
  check('causes: a settled read-back appears on the job step', retry.observedStep);
  check('causes: unreachable systems promise another automatic attempt only on queued jobs', retry.queuedRetryWords && !retry.parkedRetryWords);
  check('causes: delivery wording follows the queued job state', retry.queuedDeliveryWords && !retry.parkedDeliveryWords);
  check('causes: an unconfirmed restore links to the rollback job', retry.rollbackLink);
  check('causes: upload recovery directs Retry to the earlier delivery job', retry.recoveryLink === 'Open the earlier job' && !retry.recoveryRetry, JSON.stringify(retry));
  check('causes: held rollback is shown alongside the adapter cause', retry.heldText.includes('The application has not shown the selected certificate.') && retry.heldText.includes('Automatic rollback was held back.'));
  check('causes: the Entra upload points to the check without promising verification, delivery, or rollback',
    retry.checkUpload && !retry.parkedUploadRollback && retry.entraText.includes('check the upload') && !/verified|delivered|roll back delivery/i.test(retry.entraText), retry.entraText);
  check('causes: a pending Entra upload points to the check even when automatic rollback was unavailable',
    retry.pendingEntraText.includes('check the upload') && !/verified|delivered|roll back delivery/i.test(retry.pendingEntraText), retry.pendingEntraText);
}
