// Deterministic security & reliability rules tailored to AI/vibe-coded web apps.
// Every finding includes a plain-English fix prompt users can paste into Cursor/Lovable/Claude.

export const LINE_RULES = [
  {
    id: 'HARDCODED_OPENAI_KEY',
    severity: 'CRITICAL',
    penalty: 25,
    title: 'Possible hardcoded OpenAI/API secret key',
    pattern: /\bsk-[A-Za-z0-9_-]{20,}\b/,
    fixPrompt:
      'Move this hardcoded API key into process.env.OPENAI_API_KEY, add .env to .gitignore, and rotate the exposed key immediately in your provider dashboard.',
  },
  {
    id: 'HARDCODED_GOOGLE_KEY',
    severity: 'CRITICAL',
    penalty: 25,
    title: 'Possible hardcoded Google/Gemini API key',
    pattern: /\bAIza[0-9A-Za-z_-]{20,}\b/,
    fixPrompt:
      'Move this Google API key out of source code into an environment variable (process.env.GEMINI_API_KEY), restrict it in Google Cloud Console, and rotate it.',
  },
  {
    id: 'HARDCODED_AWS_KEY',
    severity: 'CRITICAL',
    penalty: 25,
    title: 'Possible hardcoded AWS access key ID',
    pattern: /\bAKIA[0-9A-Z]{16}\b/,
    fixPrompt:
      'Remove this AWS access key from source code immediately, revoke it in IAM, and load credentials via environment variables or an IAM role.',
  },
  {
    id: 'HARDCODED_GITHUB_TOKEN',
    severity: 'CRITICAL',
    penalty: 25,
    title: 'Possible hardcoded GitHub personal access token',
    pattern: /\bghp_[A-Za-z0-9]{20,}\b/,
    fixPrompt:
      'Revoke this GitHub token in GitHub Settings -> Developer settings and load it from an environment variable instead.',
  },
  {
    id: 'OPEN_CORS',
    severity: 'HIGH',
    penalty: 12,
    title: 'Wildcard or unrestricted CORS configuration',
    pattern: /(Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*['"]|cors\(\s*\))/,
    fixPrompt:
      'Restrict CORS to only your real frontend domain(s) using an allowlist from process.env.ALLOWED_ORIGINS instead of allowing all origins (*).',
  },
  {
    id: 'DANGEROUS_EVAL',
    severity: 'HIGH',
    penalty: 15,
    title: 'Dynamic code execution via eval() or new Function()', // vibeguard-ignore
    pattern: /((?<!\.)\beval|new\s+Function)\s*\(/,
    fixPrompt:
      'Replace eval() / new Function() with a safe parser, explicit switch/map lookup, or JSON.parse() so untrusted input cannot execute arbitrary code.', // vibeguard-ignore
  },
  {
    id: 'SQL_TEMPLATE_INTERPOLATION',
    severity: 'HIGH',
    penalty: 15,
    title: 'Possible SQL injection via template string interpolation',
    pattern: /`[^`]*\b(SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{/i,
    fixPrompt:
      'Convert this interpolated SQL query to a parameterized query using placeholders ($1, $2 or ?) so user input cannot inject SQL.',
  },
  {
    id: 'STACK_TRACE_LEAK',
    severity: 'LOW',
    penalty: 5,
    title: 'Possible stack trace leaked in HTTP response',
    pattern: /(res\.(json|send)|return).{0,40}\berr(or)?\.stack\b/,
    fixPrompt:
      'Log err.stack on the server only, and return a generic safe error message to clients in production responses.',
  },
  {
    id: 'SUPABASE_SERVICE_ROLE_EXPOSED',
    severity: 'CRITICAL',
    penalty: 25,
    title: 'Supabase service_role key exposed in client-side env var',
    pattern: /\b(NEXT_PUBLIC|VITE|REACT_APP|PUBLIC)_[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*\b/,
    fixPrompt:
      'Never expose Supabase service_role keys with NEXT_PUBLIC_, VITE_, or REACT_APP_ prefixes. Use the anon key with Row Level Security (RLS) on the client, and keep service_role strictly on the server.',
  },
  {
    id: 'HARDCODED_JWT_SECRET',
    severity: 'CRITICAL',
    penalty: 25,
    title: 'Hardcoded JWT signing secret',
    pattern: /\b(JWT_SECRET|jwtSecret)\s*[:=]\s*['"][^'"]{4,}['"]/,
    fixPrompt:
      'Replace this hardcoded JWT secret with process.env.JWT_SECRET, generate a strong random value (32+ bytes), and fail startup if the env var is missing in production.',
  },
  {
    id: 'JWT_NONE_ALG',
    severity: 'CRITICAL',
    penalty: 25,
    title: 'Insecure JWT "none" algorithm allowed',
    pattern: /\balgorithms?\s*:\s*(\[\s*)?['"]none['"]/i,
    fixPrompt:
      'Remove "none" from the JWT algorithm configuration and explicitly pin a strong algorithm like HS256 or RS256 during both signing and verification.',
  },
  {
    id: 'UNSAFE_INNER_HTML',
    severity: 'HIGH',
    penalty: 12,
    title: 'Potential XSS via dangerouslySetInnerHTML or innerHTML', // vibeguard-ignore
    pattern: /(dangerouslySetInnerHTML|\.innerHTML\s*=)/, // vibeguard-ignore
    fixPrompt:
      'Avoid raw HTML injection with dangerouslySetInnerHTML or innerHTML. Render plain text safely (textContent / React JSX) or sanitize untrusted HTML with DOMPurify first.', // vibeguard-ignore
  },
];

export const PROJECT_FIX_PROMPTS = {
  ENV_NOT_IGNORED:
    'Add `.env` and `.env.*` (keeping `!.env.example`) to your `.gitignore` file so secret keys are never accidentally committed to GitHub.',
  MISSING_RATE_LIMIT:
    'Add rate limiting middleware (e.g., express-rate-limit or Redis Token Bucket) to all public and AI-calling API endpoints to prevent abuse and surprise API bills.',
};
