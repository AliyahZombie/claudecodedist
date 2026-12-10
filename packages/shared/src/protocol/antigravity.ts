/** Native Antigravity CLI 1.5.27 consumer Google OAuth protocol, verified with the real executable. */
export const SUPPORTED_AGY_VERSIONS: readonly string[] = ['1.5.27'];
/** Public desktop application identifier embedded in the original CLI; not an account credential. */
export const AGY_OAUTH_CLIENT_ID = '1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com';
export const AGY_OAUTH_HOST = 'oauth2.googleapis.com';
export const AGY_OAUTH_PATH = '/token';
export const AGY_CODE_HOSTS: readonly string[] = ['cloudcode-pa.googleapis.com', 'daily-cloudcode-pa.googleapis.com'];
export const AGY_USERINFO_HOST = 'www.googleapis.com';
export const AGY_USERINFO_PATH = '/oauth2/v2/userinfo';
export const AGY_TELEMETRY_HOST = 'play.googleapis.com';
export const AGY_AICODE_HOST = 'aicode.googleapis.com';
export const AGY_MANAGED_HOSTS: readonly string[] = [...AGY_CODE_HOSTS, AGY_OAUTH_HOST, AGY_USERINFO_HOST, AGY_TELEMETRY_HOST, AGY_AICODE_HOST];

export function isAgyCredentialHost(host: string): boolean {
  return AGY_CODE_HOSTS.includes(host) || host === AGY_USERINFO_HOST || host === AGY_AICODE_HOST;
}
