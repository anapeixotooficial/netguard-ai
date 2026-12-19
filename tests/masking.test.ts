import { describe, expect, it } from 'vitest';
import { maskSensitiveData, maskStructuredContext } from '../src/security/masking.js';

describe('security/masking', () => {
  it('masks emails, internal hostnames, tokens, CPFs and usernames', () => {
    const raw =
      'Alerta em srv-prod-01.internal e db-financeiro-02.corp para analista@empresa.com.br user=admin_root CPF 123.456.789-00 Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature12345';

    const { masked, redactions } = maskSensitiveData(raw);

    expect(masked).not.toContain('srv-prod-01.internal');
    expect(masked).not.toContain('db-financeiro-02.corp');
    expect(masked).not.toContain('analista@empresa.com.br');
    expect(masked).not.toContain('admin_root');
    expect(masked).not.toContain('123.456.789-00');
    expect(masked).not.toContain('eyJhbGciOiJIUzI1NiJ9');

    expect(masked).toContain('[HOST_MASKED]');
    expect(masked).toContain('[EMAIL_MASKED]');
    expect(masked).toContain('user=[USER_MASKED]');
    expect(masked).toContain('[CPF_MASKED]');
    expect(masked).toContain('[TOKEN_MASKED]');
    expect(redactions.total).toBeGreaterThanOrEqual(6);
  });

  it('preserves public RFC 5737 IPs and security signatures while masking nested objects', () => {
    const obj = {
      srcIp: '198.51.100.42',
      note: 'Contato: soc@exemplo.org em dc-ad-01.local',
      tags: ['PORT_SCAN', 'user=deploy'],
    };

    const sanitized = maskStructuredContext(obj) as typeof obj;
    expect(sanitized.srcIp).toBe('198.51.100.42');
    expect(sanitized.note).toContain('[EMAIL_MASKED]');
    expect(sanitized.note).toContain('[HOST_MASKED]');
    expect(sanitized.tags[1]).toBe('user=[USER_MASKED]');
  });
});
