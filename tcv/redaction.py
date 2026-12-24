import re
from urllib.parse import parse_qsl, quote, quote_plus, urlencode, urlsplit, urlunsplit

SENSITIVE_KEYS = {"token", "auth", "authorization", "key", "apikey", "jwt", "session"}


def redact_token(value: str) -> str:
    if not value:
        return value
    return "[REDACTED]"


def redact_url(url: str) -> str:
    split = urlsplit(url)
    pairs = []
    for key, value in parse_qsl(split.query, keep_blank_values=True):
        pairs.append((key, "[REDACTED]" if key.lower() in SENSITIVE_KEYS else value))
    return urlunsplit((split.scheme, split.netloc, split.path, urlencode(pairs), ""))


def redact_text(text: str) -> str:
    redacted = re.sub(
        r"(?i)(token|apikey|authorization|jwt|session)=([^&;\s]+)",
        r"\1=[REDACTED]",
        text,
    )
    return re.sub(
        r"(?i)(authorization\s*:\s*bearer\s+)([^\s,;]+)",
        r"\1[REDACTED]",
        redacted,
    )


def redact_secret(value, secret: str | None):
    """Remove a known secret from every string in ``value``, whatever key carries it."""
    secret = (secret or "").strip()  # a token read from a file can carry a line break
    if not secret:
        return value
    if isinstance(value, str):
        for form in (secret, quote(secret, safe=""), quote_plus(secret), repr(secret)[1:-1]):
            value = value.replace(form, "[REDACTED]")
        return value
    if isinstance(value, dict):
        return {key: redact_secret(item, secret) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_secret(item, secret) for item in value]
    return value
