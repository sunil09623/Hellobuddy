import { describe, expect, it } from 'vitest';
import { usernameCandidateFromEmail } from './auth-helpers.js';

describe('SSO username candidates', () => {
  it('uses the email local part as a normalized default username', () => {
    expect(usernameCandidateFromEmail('Jamie.River@example.com')).toBe('jamie_river');
  });

  it('keeps generated usernames valid and unique suffixes within the length limit', () => {
    expect(usernameCandidateFromEmail('a@example.com')).toBe('a__');
    const suffixed = usernameCandidateFromEmail(`${'x'.repeat(30)}@example.com`, 1);
    expect(suffixed).toBe(`${'x'.repeat(22)}_1`);
    expect(suffixed).toHaveLength(24);
  });
});
