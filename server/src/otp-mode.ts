import { z } from 'zod';

export const TEST_OTP_CODE = '1111';

type OtpEnvironment = {
  ENABLE_OTP?: string;
  NODE_ENV?: string;
  RAILWAY_ENVIRONMENT_NAME?: string;
};

export function getEmailOtpEnabled(environment: OtpEnvironment) {
  const setting = environment.ENABLE_OTP?.trim().toLowerCase();
  if (setting !== undefined && setting !== 'true' && setting !== 'false') {
    throw new Error('ENABLE_OTP must be set to true or false');
  }
  const enabled = setting !== 'false';
  if (!enabled && (environment.NODE_ENV !== 'development' || environment.RAILWAY_ENVIRONMENT_NAME)) {
    throw new Error('ENABLE_OTP=false is allowed only in local development');
  }
  return enabled;
}

export function createOtpCodeSchema(emailOtpEnabled: boolean) {
  return emailOtpEnabled ? z.string().regex(/^\d{6}$/) : z.literal(TEST_OTP_CODE);
}
