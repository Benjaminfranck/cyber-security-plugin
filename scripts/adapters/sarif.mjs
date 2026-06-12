// Generic SARIF 2.1.0 → sec findings (minus category/source). Zero dependencies.
// GitHub security-severity buckets: >=9 critical, >=7 high, >=4 medium, >0 low.
export function severityFromSarif(props = {}, level = 'warning') {
  const ss = props['security-severity'] != null ? Number(props['security-severity']) : NaN;
  if (!Number.isNaN(ss)) {
    if (ss >= 9.0) return 'critical';
    if (ss >= 7.0) return 'high';
    if (ss >= 4.0) return 'medium';
    if (ss > 0) return 'low';
  }
  switch (level) {
    case 'error': return 'high';
    case 'warning': return 'medium';
    case 'note': return 'low';
    default: return 'info';
  }
}

export function cweFromRule(rule = {}) {
  const tags = rule.properties?.tags ?? [];
  for (const t of tags) {
    const m = /cwe[-/](\d+)/i.exec(t);
    if (m) return `CWE-${m[1]}`;
  }
  // relationships → taxa (spec-correct path)
  for (const rel of rule.relationships ?? []) {
    const id = rel.target?.id;
    if (id && /^\d+$/.test(id)) return `CWE-${id}`;
  }
  return null;
}

// `enrich(finding, res, rule)` (optional) runs per result at construction time and returns the
// finding to push. Use it to bind result-specific data (e.g. a masked secret) to the correct
// result without positional array coupling between findings and `runs.flatMap(results)`.
export function sarifToFindings(sarif, { source, category, runId, worker, defaultCwe = 'CWE-1395', cve = null, enrich } = {}) {
  const out = [];
  let n = 0;
  for (const run of sarif.runs ?? []) {
    const rules = new Map((run.tool?.driver?.rules ?? []).map(r => [r.id, r]));
    for (const res of run.results ?? []) {
      const rule = rules.get(res.ruleId) ?? {};
      const props = rule.properties ?? {};
      const loc = res.locations?.[0]?.physicalLocation ?? {};
      const file = loc.artifactLocation?.uri ?? null;
      const line = loc.region?.startLine ?? null;
      const snippet = loc.region?.snippet?.text ?? undefined;
      const fp = res.partialFingerprints ? Object.values(res.partialFingerprints).join(':') : `${res.ruleId}:${file}:${line}`;
      const id = `${runId}-${worker}-${String(++n).padStart(3, '0')}`;
      let finding = {
        id, source, category,
        cwe: cweFromRule(rule) ?? defaultCwe,
        cve: res.properties?.cve ?? cve ?? undefined,
        severity: severityFromSarif(props, res.level),
        confidence: 0.85,
        title: (rule.name || res.ruleId || 'finding').toString(),
        description: res.message?.text ?? rule.help?.text ?? '',
        location: file ? { file, line } : undefined,
        evidence: { snippet, scannerRef: `sarif#${fp}` },
        scores: {},
        fingerprint: fp,
        fix: { recommendation: rule.help?.text ?? '' }
      };
      if (enrich) finding = enrich(finding, res, rule);
      out.push(finding);
    }
  }
  return out;
}
