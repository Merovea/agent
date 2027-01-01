import { ExposureApiError, normalizeEmail, runExposureCheck } from './exposure.mjs';

export async function runExposureCommand(positional, flags, { fetchImpl, baseUrl, log, fail }) {
  const domain = positional[1];
  if (domain === undefined) {
    fail('usage: merovea-agent exposure check <domain> [--email <address>]');
  }
  const email = typeof flags.email === 'string' ? flags.email : undefined;
  let result;
  try {
    result = await runExposureCheck(
      { domain, ...(email === undefined ? {} : { email }) },
      { baseUrl: baseUrl(flags['base-url']), fetchImpl },
    );
  } catch (error) {
    if (error instanceof ExposureApiError) fail(error.message);
    throw error;
  }

  if (flags.json === true) {
    log(JSON.stringify(result, null, 2));
    return;
  }

  const report = result.report ?? {};
  const counts = report.counts ?? {};
  log(`Exposure of ${report.domain ?? domain}`);
  log(`Headline: ${String(report.headline ?? 'unknown').replace('_', ' ')}`);
  log(
    `To fix: ${String(counts.toFix ?? 0)}  Unverified: ${String(counts.unverified ?? 0)}  Subdomains: ${String(counts.subdomains ?? 0)}`,
  );
  if (report.partial === true) {
    log('Partial: a public source did not answer, so this is not a full measurement.');
  }

  const fixFirst = Array.isArray(report.fixFirst) ? report.fixFirst : [];
  if (fixFirst.length > 0) {
    log('');
    log('Fix first');
    for (const finding of fixFirst.slice(0, 5)) {
      const evidence =
        finding.evidence === null || finding.evidence === undefined
          ? ''
          : `: ${String(finding.evidence).replace(/[\r\n]+/g, ' ')}`;
      log(`- ${String(finding.key)}${evidence}`);
    }
  }
  if (result.emailed === true && email !== undefined) {
    log(`\nReport emailed to ${normalizeEmail(email) ?? email}.`);
  }
}
