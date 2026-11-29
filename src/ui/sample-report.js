// Illustrative audit used by the landing's SSR demo and the dashboard's
// "View sample report" button. Not a real scan — representative data only.
// Shape matches the /api/audit/zone response (summary + enriched findings).
export const SAMPLE_REPORT = {
  zone_name: 'example.com',
  zone_id: 'sample',
  sample: true,
  framework_versions: {
    nist_800_53: 'NIST SP 800-53 Rev 5',
    cis_controls: 'CIS Controls v8',
    nist_ai_rmf: 'NIST AI RMF 1.0',
    owasp_llm: 'OWASP Top 10 for LLM 2025',
  },
  summary: {
    score: 78,
    scoring: 'severity_weighted',
    total_checks: 16,
    passed: 9,
    failed: 3,
    warnings: 2,
    errors: 0,
    na: 2,
    open_critical: 1,
    open_high: 2,
  },
  findings: [
    {
      id: 'CF-WAF-001', name: 'OWASP Core Rule Set is enabled', category: 'WAF', severity: 'CRITICAL', status: 'FAIL',
      message: 'OWASP Core Ruleset is not deployed on the http_request_firewall_managed phase.',
      remediation: 'Deploy the Cloudflare Managed Ruleset (OWASP CRS) in block mode for this zone.',
      dashboard_hint: 'Security → WAF → Managed rules',
      nist_controls: ['SI-3', 'SC-7'], cis_controls: [], nist_ai_rmf: [], owasp_llm: [],
      resolved_controls: {
        nist: [
          { id: 'SI-3', title: 'Malicious Code Protection', family: 'System and Information Integrity', url: 'https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_53_5_1_1/home?element=SI-3' },
          { id: 'SC-7', title: 'Boundary Protection', family: 'System and Communications Protection', url: 'https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_53_5_1_1/home?element=SC-7' },
        ], cis: [], nist_ai_rmf: [], owasp_llm: [],
      },
    },
    {
      id: 'CF-HSTS-001', name: 'HTTP Strict Transport Security is enabled', category: 'Transport Security', severity: 'HIGH', status: 'FAIL',
      message: 'security_header.strict_transport_security.enabled is false — browsers can be downgraded to HTTP.',
      remediation: 'Enable HSTS in SSL/TLS → Edge Certificates → HTTP Strict Transport Security.',
      dashboard_hint: 'SSL/TLS → Edge Certificates',
      nist_controls: ['SC-8', 'SC-8(1)'], cis_controls: ['3.10'], nist_ai_rmf: [], owasp_llm: [],
      resolved_controls: {
        nist: [{ id: 'SC-8(1)', title: 'Transmission Confidentiality and Integrity | Cryptographic Protection', family: 'System and Communications Protection', url: 'https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_53_5_1_1/home?element=SC-8' }],
        cis: [{ id: '3.10', title: 'Encrypt Sensitive Data in Transit', group: 'Data Protection', implementation_groups: ['IG1'] }],
        nist_ai_rmf: [], owasp_llm: [],
      },
    },
    {
      id: 'CF-PQC-001', name: 'Origin Post-Quantum Encryption is enabled', category: 'Post-Quantum', severity: 'LOW', status: 'FAIL',
      message: 'Origin Post-Quantum Encryption is "off" — the edge-to-origin leg uses classical key agreement only.',
      remediation: 'Set it to "preferred" or "supported" so Cloudflare negotiates post-quantum key agreement to your origin.',
      dashboard_hint: 'SSL/TLS → Edge Certificates',
      nist_controls: ['SC-8', 'SC-13'], cis_controls: [], nist_ai_rmf: [], owasp_llm: [],
    },
    {
      id: 'CF-DNS-004', name: 'DMARC policy is enforcing', category: 'DNS', severity: 'MEDIUM', status: 'WARNING',
      message: 'No DMARC record at _dmarc.example.com. If this domain sends email, publish an enforcing policy.',
      remediation: 'Publish a DMARC record with p=quarantine or p=reject.',
      dashboard_hint: 'DNS → Records',
      nist_controls: ['SI-8'], cis_controls: [], nist_ai_rmf: [], owasp_llm: [],
    },
    {
      id: 'CF-TUN-001', name: 'No stale Cloudflare Tunnels', category: 'Network Policy', severity: 'LOW', status: 'WARNING',
      message: '1 of 3 Cloudflare Tunnel(s) are inactive or down: legacy-db-tunnel.',
      remediation: 'Remove tunnels you no longer use so every internal path is accounted for.',
      dashboard_hint: 'Zero Trust → Networks → Tunnels',
      nist_controls: ['CA-9', 'AC-3'], cis_controls: [], nist_ai_rmf: [], owasp_llm: [],
    },
    {
      id: 'AI-GW-002', name: 'AI Gateways enable Guardrails', category: 'AI Gateway', severity: 'MEDIUM', status: 'PASS',
      message: 'Guardrails configured on all 1 AI Gateway(s) (prompt + response set to BLOCK).',
      nist_controls: ['SI-3'], cis_controls: [], nist_ai_rmf: ['MEASURE-2.6'], owasp_llm: ['LLM01'],
      resolved_controls: {
        nist: [], cis: [],
        nist_ai_rmf: [{ id: 'MEASURE-2.6', title: 'AI system safety risks are evaluated', url: 'https://www.nist.gov/itl/ai-risk-management-framework' }],
        owasp_llm: [{ id: 'LLM01', title: 'Prompt Injection', url: 'https://genai.owasp.org/llmrisk/llm01-prompt-injection/' }],
      },
    },
    {
      id: 'AI-GW-003', name: 'AI Gateways enforce rate limiting', category: 'AI Gateway', severity: 'MEDIUM', status: 'PASS',
      message: 'Rate limiting configured on all 1 AI Gateway(s).',
      nist_controls: ['SC-5'], cis_controls: [], nist_ai_rmf: ['MANAGE-2.1'], owasp_llm: ['LLM10'],
    },
    {
      id: 'AI-GW-001', name: 'AI Gateways require Authenticated Gateway', category: 'AI Gateway', severity: 'HIGH', status: 'PASS',
      message: 'Authenticated Gateway configured on all 1 AI Gateway(s).',
      nist_controls: ['AC-3', 'IA-2'], cis_controls: [], nist_ai_rmf: ['MANAGE-2.1'], owasp_llm: [],
    },
    {
      id: 'CF-SSL-001', name: 'SSL/TLS mode is Full (Strict)', category: 'SSL / TLS', severity: 'HIGH', status: 'PASS',
      message: 'SSL/TLS mode is "strict".',
      nist_controls: ['SC-8', 'SC-13'], cis_controls: [], nist_ai_rmf: [], owasp_llm: [],
    },
    {
      id: 'CF-TLS-001', name: 'Minimum TLS version is 1.2 or higher', category: 'SSL / TLS', severity: 'HIGH', status: 'PASS',
      message: 'Minimum TLS version is 1.2.',
      nist_controls: ['SC-8', 'SC-23'], cis_controls: ['3.10'], nist_ai_rmf: [], owasp_llm: [],
    },
    {
      id: 'CF-DNS-001', name: 'DNSSEC is enabled and active', category: 'DNS', severity: 'HIGH', status: 'PASS',
      message: 'DNSSEC status is active with algorithm 13 (ECDSA P-256 SHA-256).',
      nist_controls: ['SC-8', 'SC-20'], cis_controls: [], nist_ai_rmf: [], owasp_llm: [],
    },
    {
      id: 'CF-GW-001', name: 'Zero Trust Gateway enforces information-flow policies', category: 'Network Policy', severity: 'MEDIUM', status: 'PASS',
      message: '4 of 6 Gateway rule(s) actively enforce information flow.',
      nist_controls: ['AC-4', 'SC-7'], cis_controls: [], nist_ai_rmf: [], owasp_llm: [],
    },
    {
      id: 'CF-LOG-001', name: 'Active Logpush job is configured', category: 'Observability', severity: 'HIGH', status: 'PASS',
      message: '1 active Logpush job exporting HTTP request logs.',
      nist_controls: ['AU-2'], cis_controls: ['6.1', '8.2'], nist_ai_rmf: [], owasp_llm: [],
    },
    {
      id: 'CF-BOT-001', name: 'Bot Fight Mode / Bot Management is active', category: 'Bot Protection', severity: 'HIGH', status: 'PASS',
      message: 'Super Bot Fight Mode is enabled.',
      nist_controls: ['SC-5'], cis_controls: [], nist_ai_rmf: [], owasp_llm: [],
    },
    {
      id: 'CF-ORIGIN-001', name: 'Authenticated Origin Pulls (mTLS)', category: 'Transport Security', severity: 'HIGH', status: 'NA',
      message: 'No customer origin to authenticate — zone served entirely by Cloudflare.',
      nist_controls: ['SC-8', 'MA-9'], cis_controls: [], nist_ai_rmf: [], owasp_llm: [],
    },
    {
      id: 'ZT-001', name: 'MFA enforced on all Access applications', category: 'Zero Trust', severity: 'HIGH', status: 'NA',
      message: 'No Access applications configured on this account.',
      nist_controls: ['IA-2'], cis_controls: ['6.3', '6.4'], nist_ai_rmf: [], owasp_llm: [],
    },
  ],
};
