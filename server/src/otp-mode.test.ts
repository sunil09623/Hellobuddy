import { describe, expect, it } from 'vitest';
import { createOtpCodeSchema, getEmailOtpEnabled } from './otp-mode.js';

describe('email OTP mode', () => {
  it('defaults to real email OTP and accepts the environment flag', () => {
    expect(getEmailOtpEnabled({})).toBe(true);
    expect(getEmailOtpEnabled({ ENABLE_OTP: 'true' })).toBe(true);
    expect(getEmailOtpEnabled({ ENABLE_OTP: 'false', NODE_ENV: 'development' })).toBe(false);
  });

  it('rejects invalid or non-development dummy OTP configuration', () => {
    expect(() => getEmailOtpEnabled({ ENABLE_OTP: 'no', NODE_ENV: 'development' })).toThrow();
    expect(() => getEmailOtpEnabled({ ENABLE_OTP: 'false', NODE_ENV: 'production' })).toThrow();
    expect(() => getEmailOtpEnabled({ ENABLE_OTP: 'false', NODE_ENV: 'development', RAILWAY_ENVIRONMENT_NAME: 'production' })).toThrow();
  });

  it('accepts only six-digit email codes or the fixed development code', () => {
    const emailSchema = createOtpCodeSchema(true);
    const testSchema = createOtpCodeSchema(false);
    expect(emailSchema.safeParse('123456').success).toBe(true);
    expect(emailSchema.safeParse('1111').success).toBe(false);
    expect(testSchema.safeParse('1111').success).toBe(true);
    expect(testSchema.safeParse('123456').success).toBe(false);
  });
});
