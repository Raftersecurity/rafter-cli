"""Default secret detection patterns — verbatim port of Node.js patterns."""
from __future__ import annotations

from ..core.pattern_engine import Pattern

DEFAULT_SECRET_PATTERNS: list[Pattern] = [
    # AWS
    Pattern(
        name="AWS Access Key ID",
        # Negative lookahead excludes the canonical AWS-docs example key
        # (AKIAIOSFODNN7EXAMPLE and its siblings, which all end in EXAMPLE).
        # betterleaks skips these too (#230); matching that keeps the
        # two engines from disagreeing on a well-known public non-secret.
        regex=r"(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)(?![A-Z0-9]{9}EXAMPLE)[A-Z0-9]{16}",
        severity="critical",
        description="AWS Access Key ID detected",
    ),
    Pattern(
        name="AWS Secret Access Key",
        # Negative lookahead excludes the canonical AWS-docs example secret
        # key (wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY, which ends in
        # EXAMPLEKEY). betterleaks skips this too (#230); matching that
        # keeps the two engines from disagreeing on a well-known public
        # non-secret, mirroring the AWS Access Key ID exemption above.
        regex=r"(?i)aws(.{0,20})?['\"]?(?![0-9a-zA-Z/+]{30}EXAMPLEKEY)[0-9a-zA-Z/+]{40}['\"]?",
        severity="critical",
        description="AWS Secret Access Key detected",
    ),
    # GitHub
    Pattern(
        name="GitHub Personal Access Token",
        regex=r"ghp_[0-9a-zA-Z]{36}",
        severity="critical",
        description="GitHub Personal Access Token detected",
    ),
    Pattern(
        name="GitHub OAuth Token",
        regex=r"gho_[0-9a-zA-Z]{36}",
        severity="critical",
        description="GitHub OAuth Token detected",
    ),
    Pattern(
        name="GitHub App Token",
        regex=r"(ghu|ghs)_[0-9a-zA-Z]{36}",
        severity="critical",
        description="GitHub App Token detected",
    ),
    Pattern(
        name="GitHub Refresh Token",
        regex=r"ghr_[0-9a-zA-Z]{76}",
        severity="critical",
        description="GitHub Refresh Token detected",
    ),
    # Google
    Pattern(
        name="Google API Key",
        regex=r"AIza[0-9A-Za-z\-_]{35}",
        severity="critical",
        description="Google API Key detected",
    ),
    # AI Studio has issued only these since 2026-05-28. AQ.Ab8RN6 plus 44
    # characters, as in betterleaks' gcp-gemini-api rule; the lookahead keeps
    # a longer token from matching on its first 53 characters. Both guards are
    # ASCII classes, not \b: Python's \b counts any Unicode letter, so it missed
    # a key right after CJK text that JavaScript found.
    Pattern(
        name="Google Auth Key",
        regex=r"(?<![A-Za-z0-9_])AQ\.Ab8RN6[A-Za-z0-9_-]{44}(?![A-Za-z0-9_-])",
        severity="critical",
        description="Google auth key (AI Studio / Gemini API) detected",
    ),
    Pattern(
        name="Google OAuth",
        regex=r"(?<![0-9])[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com",
        severity="critical",
        description="Google OAuth Client ID detected",
    ),
    # Slack
    Pattern(
        name="Slack Token",
        regex=r"xox[baprs]-([0-9a-zA-Z]{10,48})",
        severity="critical",
        description="Slack Token detected",
    ),
    Pattern(
        name="Slack Webhook",
        regex=r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}",
        severity="high",
        description="Slack Webhook URL detected",
    ),
    # Stripe
    Pattern(
        name="Stripe API Key",
        regex=r"(?i)sk_live_[0-9a-zA-Z]{24}",
        severity="critical",
        description="Stripe Live API Key detected",
    ),
    Pattern(
        name="Stripe Restricted API Key",
        regex=r"(?i)rk_live_[0-9a-zA-Z]{24}",
        severity="critical",
        description="Stripe Restricted API Key detected",
    ),
    # OpenAI (rf-f5is / se-wagv, external report). The hook's Write gate is
    # regex-only and this file had NO OpenAI rule at all, so `sk-proj-` and
    # legacy keys were ALLOWED through the gate at any length while
    # `rafter secrets` caught them via betterleaks. The two engines disagreed
    # and the one guarding writes was the blind one.
    #
    # No `(?i)`: these prefixes and their base62 bodies are case-sensitive, and
    # the convention here is that prefixed vendor tokens (ghp_, AKIA, AIza, xox)
    # match case-sensitively. Lower-casing them would only add false positives.
    Pattern(
        name="OpenAI API Key",
        regex=r"sk-(proj|svcacct|admin)-[A-Za-z0-9_-]{40,}",
        severity="critical",
        description="OpenAI project/service/admin API key detected",
    ),
    Pattern(
        name="OpenAI API Key (legacy)",
        regex=r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}",
        severity="critical",
        description="OpenAI legacy API key detected",
    ),
    # Supabase (rf-f5is / se-wagv). Detected by NEITHER engine at any length.
    Pattern(
        name="Supabase Secret Key",
        regex=r"sb_secret_[A-Za-z0-9_-]{20,}",
        severity="critical",
        description="Supabase secret key detected",
    ),
    # Twilio
    Pattern(
        name="Twilio API Key",
        regex=r"SK[0-9a-fA-F]{32}",
        severity="critical",
        description="Twilio API Key detected",
    ),
    # HashiCorp Vault
    Pattern(
        name="HashiCorp Vault Token",
        regex=r"hvs\.[a-zA-Z0-9_-]{90,}",
        severity="critical",
        description="HashiCorp Vault service token detected",
    ),
    # Generic
    Pattern(
        name="Generic API Key",
        regex=r"(?i)(?<![a-zA-Z0-9_])(api[_\-]?key|apikey)\s{0,64}[:=]\s{0,64}['\"](?=[0-9a-zA-Z\-_]*[0-9])[0-9a-zA-Z\-_]{16,256}['\"]",
        severity="high",
        description="Generic API key pattern detected",
    ),
    Pattern(
        name="Generic Secret",
        regex=r"(?i)(?<![a-zA-Z0-9_])(secret|password|passwd|pwd)\s{0,64}[:=]\s{0,64}['\"](?=[^\s'\"]*[0-9])(?=[^\s'\"]*[a-zA-Z])[0-9a-zA-Z\-_!@#$%^&*()]{12,256}['\"]",
        severity="high",
        description="Generic secret pattern detected",
    ),
    Pattern(
        name="Private Key",
        regex=r"-----BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----",
        severity="critical",
        description="Private key detected",
    ),
    Pattern(
        name="Bearer Token",
        regex=r"(?i)bearer\s{1,64}(?=[a-zA-Z0-9\-_\.=]*[0-9])(?=[a-zA-Z0-9\-_\.=]*[a-zA-Z])[a-zA-Z0-9\-_\.=]{20,512}",
        severity="high",
        description="Bearer token detected",
    ),
    # Database
    Pattern(
        name="Database Connection String",
        regex=r"(?i)(postgres|mysql|mongodb)://[^\s:@]{1,256}:[^\s@]{1,512}@[^\s]+",
        severity="critical",
        description="Database connection string with credentials detected",
    ),
    # JWT
    Pattern(
        name="JSON Web Token",
        regex=r"eyJ[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,2048}",
        severity="high",
        description="JWT token detected",
    ),
    # npm
    Pattern(
        name="npm Access Token",
        regex=r"npm_[A-Za-z0-9]{36}",
        severity="critical",
        description="npm access token detected",
    ),
    # PyPI
    Pattern(
        name="PyPI Token",
        regex=r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,1024}",
        severity="critical",
        description="PyPI API token detected",
    ),
    # DigitalOcean
    Pattern(
        name="DigitalOcean Personal Access Token",
        regex=r"dop_v1_[a-f0-9]{64}",
        severity="critical",
        description="DigitalOcean Personal Access Token detected",
    ),
    # Mailchimp
    Pattern(
        name="Mailchimp API Key",
        regex=r"[a-f0-9]{32}-us\d{1,2}",
        severity="critical",
        description="Mailchimp API Key detected",
    ),
    # SendGrid
    Pattern(
        name="SendGrid API Key",
        regex=r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}",
        severity="critical",
        description="SendGrid API Key detected",
    ),
    # Datadog (#23). API keys are 32 hex chars and app keys 40 hex chars, normally set as DD_API_KEY /
    # DD_APP_KEY. A bare 32-char hex string is usually an MD5 hash, so the match is anchored on the
    # Datadog context instead of matching any 32-char hex string. The anchor allows an optional
    # separator and an api/app/application word between the keyword and `key`, so DATADOG_API_KEY,
    # datadog_api_key and the DD-API-KEY header also match; the trailing \b pins the length, so a
    # 36-hex run does not match.
    Pattern(
        name="Datadog API Key",
        regex=r"(?i)(?<![a-z0-9])(?:dd|datadog)[_.-]?(?:api|app|application)?[_.-]?key\b[^a-zA-Z0-9]{0,20}[a-f0-9]{32}(?:[a-f0-9]{8})?\b",
        severity="critical",
        description="Datadog API key detected",
    ),
]


def get_patterns_by_severity(severity: str) -> list[Pattern]:
    return [p for p in DEFAULT_SECRET_PATTERNS if p.severity == severity]


def get_critical_patterns() -> list[Pattern]:
    return get_patterns_by_severity("critical")
