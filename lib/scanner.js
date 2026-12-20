/**
 * SecGuard secret scanner.
 *
 * Pure JavaScript, no Forge APIs: it takes plain text (code, a diff, a Jira
 * description, a comment...) and returns a list of findings. Keeping it pure
 * means we can unit-test it locally with plain Node (see test/scanner.test.mjs).
 */

/**
 * Each rule has:
 *  - id:          stable identifier, used for de-duplication and Jira labels
 *  - name:        human readable name shown to users
 *  - severity:    CRITICAL | HIGH | MEDIUM | LOW
 *  - regex:       a global regex; capture group 1 (if present) is the secret itself
 *  - remediation: what the developer should do about it
 */
export const RULES = [
  {
    id: 'private-key',
    name: 'Private key',
    severity: 'CRITICAL',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
    remediation: 'Remove the key from the repository, generate a new key pair and revoke the old public key everywhere it is trusted.'
  },
  {
    id: 'aws-access-key',
    name: 'AWS access key ID',
    severity: 'CRITICAL',
    regex: /\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b/g,
    remediation: 'Deactivate the key in AWS IAM immediately, create a new one and load it from a secret manager.'
  },
  {
    id: 'aws-secret-key',
    name: 'AWS secret access key',
    severity: 'CRITICAL',
    regex: /aws_?secret_?access_?key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/gi,
    remediation: 'Rotate the AWS credentials in IAM and move them to a secret manager.'
  },
  {
    id: 'atlassian-api-token',
    name: 'Atlassian API token',
    severity: 'CRITICAL',
    regex: /\b(ATATT[A-Za-z0-9_\-=]{60,})/g,
    remediation: 'Revoke the token at id.atlassian.com > Security > API tokens and create a new one.'
  },
  {
    id: 'github-token',
    name: 'GitHub token',
    severity: 'CRITICAL',
    regex: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g,
    remediation: 'Revoke the token in GitHub > Settings > Developer settings and issue a new one.'
  },
  {
    id: 'gitlab-token',
    name: 'GitLab personal access token',
    severity: 'CRITICAL',
    regex: /\b(glpat-[A-Za-z0-9_\-]{20,})\b/g,
    remediation: 'Revoke the token in GitLab > Preferences > Access tokens.'
  },
  {
    id: 'slack-token',
    name: 'Slack token',
    severity: 'HIGH',
    regex: /\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/g,
    remediation: 'Revoke the token in the Slack app settings and reinstall the app.'
  },
  {
    id: 'slack-webhook',
    name: 'Slack webhook URL',
    severity: 'HIGH',
    regex: /(https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9_]+)/g,
    remediation: 'Delete the webhook in Slack and create a new one stored outside the code.'
  },
  {
    id: 'stripe-key',
    name: 'Stripe secret key',
    severity: 'CRITICAL',
    regex: /\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b/g,
    remediation: 'Roll the key in the Stripe dashboard (Developers > API keys).'
  },
  {
    id: 'google-api-key',
    name: 'Google API key',
    severity: 'HIGH',
    regex: /\b(AIza[0-9A-Za-z_\-]{35})\b/g,
    remediation: 'Delete or restrict the key in Google Cloud Console > APIs & Services > Credentials.'
  },
  {
    id: 'openai-key',
    name: 'OpenAI / Anthropic API key',
    severity: 'HIGH',
    regex: /\b(sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{32,})\b/g,
    remediation: 'Revoke the key in the provider console and create a new one.'
  },
  {
    id: 'jwt',
    name: 'JSON Web Token',
    severity: 'MEDIUM',
    regex: /\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b/g,
    remediation: 'Invalidate the session/token and avoid committing tokens; use short-lived tokens.'
  },
  {
    id: 'db-connection-string',
    name: 'Database URL with password',
    severity: 'HIGH',
    regex: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:/@]+:[^\s@/]{3,}@[^\s'"<>]+)/gi,
    remediation: 'Change the database password and read the connection string from an environment variable.'
  },
  {
    id: 'generic-password',
    name: 'Hard-coded password / secret',
    severity: 'MEDIUM',
    // password = "..."  |  "api_key": "..."  |  SECRET_TOKEN='...'
    regex: /(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\w*["']?\s*[:=]\s*["']([^"'\s]{8,})["']/gi,
    remediation: 'Move the value to a secret manager or environment variable and rotate it.'
  },
  {
    id: 'config-password',
    name: 'Password / secret in config file',
    severity: 'MEDIUM',
    // YAML, .properties, .env and compose files: unquoted values such as  password: s3cr3t  or  - DB_PASSWORD=s3cr3t
    regex: /^\s*(?:-\s*)?[\w.-]*(?:password|passwd|secret|token|api[_-]?key)[\w.-]*\s*[:=]\s*([^\s"'#$][^\s"'#]{7,})\s*(?:#.*)?$/gim,
    remediation: 'Reference the value from a secret store (Kubernetes Secret, Vault, CI secrets) instead of the config file, and rotate it.'
  }
];

/** Values that look like secrets but are obviously placeholders. */
const PLACEHOLDER = /^(?:x+|\*+|<.*>|\$\{.*\}|\{\{.*\}\}|changeme|password|your[_-]?.*|example.*|dummy.*|test.*|xxx.*|placeholder.*|process\.env.*)$/i;

/**
 * True when a value was already masked (by SecGuard or anyone else), e.g.
 * "AKIA****MPLE" or "postgres://admin:********@db". Avoids false positives
 * on cleaned-up tickets.
 */
export function isAlreadyMasked(secret) {
  return /\*{3,}/.test(secret);
}

/**
 * Hide most of a secret so we never re-leak it into Jira, logs or Rovo chat.
 * "AKIAIOSFODNN7EXAMPLE" -> "AKIA************MPLE"
 */
export function mask(secret) {
  if (!secret) return '';
  if (secret.length <= 8) return secret[0] + '*'.repeat(secret.length - 1);
  const visible = 4;
  return secret.slice(0, visible) + '*'.repeat(Math.min(secret.length - visible * 2, 24)) + secret.slice(-visible);
}

/**
 * Scan a block of text.
 *
 * @param {string} text           the content to scan
 * @param {object} [options]
 * @param {string} [options.source] where the text came from (file path, "issue SEC-1 description"...)
 * @param {boolean} [options.diff] if true, only lines added in a unified diff ("+...") are scanned
 * @returns {Array<{ruleId, name, severity, line, source, masked, remediation}>}
 */
export function scanText(text, options = {}) {
  const findings = [];
  if (!text || typeof text !== 'string') return findings;

  const seen = new Set();
  const lines = text.split(/\r?\n/);
  let currentFile = options.source || 'input';
  let newLineNo = 0; // line number in the new version of the file (for diffs)

  lines.forEach((rawLine, index) => {
    let line = rawLine;
    let lineNo = index + 1;

    if (options.diff) {
      // Track which file we are in: "+++ b/src/config.js"
      if (rawLine.startsWith('+++ ')) {
        currentFile = rawLine.replace(/^\+\+\+ (?:b\/)?/, '').trim();
        return;
      }
      // Hunk header: "@@ -10,7 +12,8 @@" -> new file starts at line 12
      const hunk = rawLine.match(/^@@ -\d+(?:,\d+)? \+(\d+)/);
      if (hunk) {
        newLineNo = parseInt(hunk[1], 10) - 1;
        return;
      }
      if (rawLine.startsWith('-') || rawLine.startsWith('---')) return; // removed lines: ignore
      newLineNo += 1;
      if (!rawLine.startsWith('+')) return; // context lines: ignore, only new code matters
      line = rawLine.slice(1);
      lineNo = newLineNo;
    }

    for (const rule of RULES) {
      rule.regex.lastIndex = 0;
      let match;
      while ((match = rule.regex.exec(line)) !== null) {
        const secret = match[1] || match[0];
        if ((rule.id === 'generic-password' || rule.id === 'config-password') && PLACEHOLDER.test(secret)) continue;
        if (isAlreadyMasked(secret)) continue;
        const key = `${rule.id}:${currentFile}:${secret}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({
          ruleId: rule.id,
          name: rule.name,
          severity: rule.severity,
          source: currentFile,
          line: lineNo,
          masked: mask(secret),
          remediation: rule.remediation,
          ...(options.includeSecret ? { secret, column: match.index + match[0].indexOf(secret) } : {})
        });
      }
    }
  });

  // A specific rule (e.g. "AWS secret key") and the generic one can both match
  // the same line; keep only the specific one.
  const generic = (id) => id === 'generic-password' || id === 'config-password';
  return findings.filter((f) => !generic(f.ruleId) ||
    !findings.some((o) => o !== f && !generic(o.ruleId) && o.source === f.source && o.line === f.line));
}

const SEVERITY_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

/** Sort findings most severe first. */
export function sortFindings(findings) {
  return [...findings].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
}

/** One-line-per-finding summary, safe to show to users (secrets are masked). */
export function summarize(findings) {
  if (findings.length === 0) return 'No secrets found.';
  return sortFindings(findings)
    .map((f) => `[${f.severity}] ${f.name} in ${f.source}:${f.line} (${f.masked})`)
    .join('\n');
}

/**
 * Replace every secret in `text` with its masked form.
 * Used to clean up Jira descriptions/comments after a leak.
 * @returns {{text: string, count: number}}
 */
export function redactText(text) {
  if (!text || typeof text !== 'string') return { text, count: 0 };
  let count = 0;
  let out = text;
  for (const rule of RULES) {
    rule.regex.lastIndex = 0;
    out = out.replace(rule.regex, (whole, group1) => {
      const secret = group1 || whole;
      if ((rule.id === 'generic-password' || rule.id === 'config-password') && PLACEHOLDER.test(secret)) return whole;
      if (isAlreadyMasked(secret)) return whole;
      count += 1;
      return whole.replace(secret, mask(secret));
    });
  }
  return { text: out, count };
}

/**
 * Redact secrets in Confluence storage format (XHTML) without touching markup:
 * only the text between tags is changed.
 */
export function redactMarkup(markup) {
  let count = 0;
  const out = (markup || '').split(/(<[^>]*>)/).map((part) => {
    if (part.startsWith('<')) return part;
    const r = redactText(part);
    count += r.count;
    return r.text;
  }).join('');
  return { text: out, count };
}
