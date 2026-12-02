export function usernameCandidateFromEmail(email: string, suffix = 0) {
  const localPart = email.split('@')[0] || 'user';
  const base = localPart.toLowerCase().replace(/[^a-z0-9_]/g, '_').replace(/_+/g, '_').slice(0, 24);
  const normalized = base.length >= 3 ? base : `${base}${'_'.repeat(3 - base.length)}`;
  const tail = suffix ? `_${suffix}` : '';
  return `${normalized.slice(0, 24 - tail.length)}${tail}`;
}
