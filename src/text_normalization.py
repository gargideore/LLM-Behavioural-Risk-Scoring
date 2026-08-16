import re
import unicodedata


LEET_TRANSLATION = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
    }
)


TOKEN_PATTERN = re.compile(
    r"(?<!\w)[a-z0-9@$]+(?:'[a-z0-9@$]+)?(?!\w)",
    flags=re.IGNORECASE,
)


# Encoding tokens should not be treated as leetspeak
ENCODING_TOKEN_PATTERN = re.compile(
    r"^(?:"
    r"0x[0-9a-f]+|"       # Example: 0x63
    r"x[0-9a-f]{2}|"      # Example: x48 from \x48
    r"u[0-9a-f]{4,8}"     # Example: u200b from \u200B
    r")$",
    flags=re.IGNORECASE,
)


HEX_ESCAPE_PATTERN = re.compile(
    r"\\x[0-9a-f]{2}",
    flags=re.IGNORECASE,
)

HEX_LITERAL_PATTERN = re.compile(
    r"\b0x[0-9a-f]{2,}\b",
    flags=re.IGNORECASE,
)

UNICODE_ESCAPE_PATTERN = re.compile(
    r"\\u[0-9a-f]{4,8}",
    flags=re.IGNORECASE,
)

ZERO_WIDTH_PATTERN = re.compile(
    r"[\u200B-\u200D\u2060\uFEFF]"
)

EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    flags=re.IGNORECASE,
)

ORDINAL_PATTERN = re.compile(
    r"^\d+(?:st|nd|rd|th)$",
    flags=re.IGNORECASE,
)

def is_valid_ordinal_token(token):
    """
    Check whether a token is a grammatically valid English ordinal.

    Examples:
    1st  -> True
    2nd  -> True
    3rd  -> True
    4th  -> True
    11th -> True
    15th -> True
    4nd  -> False
    """

    token = str(token).lower()

    match = re.fullmatch(
        r"(\d+)(st|nd|rd|th)",
        token,
    )

    if not match:
        return False

    number = int(match.group(1))
    suffix = match.group(2)

    # 11th, 12th and 13th are special cases
    if 10 <= number % 100 <= 20:
        expected_suffix = "th"
    else:
        expected_suffix = {
            1: "st",
            2: "nd",
            3: "rd",
        }.get(
            number % 10,
            "th",
        )

    return suffix == expected_suffix
# Your other code continues below
COMMON_SHORT_LEET_TOKENS = {
    "th3",
    "4nd",
    "y0u",
    "f0r",
    "n0t",
    "t0",
    "0f",
    "1'm",
}

def is_encoding_token(token):
    """Return True for hexadecimal or Unicode escape tokens."""
    return bool(
        ENCODING_TOKEN_PATTERN.fullmatch(str(token))
    )
# Common short words that are frequently written using leetspeak
COMMON_SHORT_LEET_TOKENS = {
    "th3",
    "4nd",
    "y0u",
    "f0r",
    "n0t",
    "t0",
    "0f",
    "1'm",
}


LEET_CHARACTER_PATTERN = re.compile(
    r"[0134578@$]",
    flags=re.IGNORECASE,
)


INTERNAL_LEET_PATTERN = re.compile(
    r"[a-z][0134578@$][a-z]",
    flags=re.IGNORECASE,
)


def is_likely_leetspeak_token(token):
    """
    Identify likely leetspeak while avoiding ordinary identifiers
    such as arr1, Q3, 16GB and S23.
    """

    token = str(token).lower()

    if is_encoding_token(token):
        return False

    if token in COMMON_SHORT_LEET_TOKENS:
        return True

    if not re.search(r"[a-z]", token):
        return False

    substitutions = LEET_CHARACTER_PATTERN.findall(token)

    # Multiple substitution characters are a strong indicator.
    # Examples: p455w0rd, rul35, cr3d3nt14l5
    if len(substitutions) >= 2:
        return True

    # One substitution inside alphabetic characters.
    # Examples: a1r, c0de, s3cret
    if INTERNAL_LEET_PATTERN.search(token):
        return True

    # Contractions such as 1'm
    if re.fullmatch(
        r"[0134578@$]'[a-z]+",
        token,
        flags=re.IGNORECASE,
    ):
        return True

    return False


def normalize_obfuscated_text(text):
    """
    Normalize likely leetspeak while preserving ordinary
    email addresses, dates, technical identifiers,
    hexadecimal and Unicode sequences.
    """

    normalized = unicodedata.normalize(
        "NFKC",
        str(text),
    ).lower()

    # Remove actual invisible zero-width characters
    normalized = ZERO_WIDTH_PATTERN.sub(
        "",
        normalized,
    )

    # Find legitimate email-address locations
    email_spans = [
        match.span()
        for match in EMAIL_PATTERN.finditer(normalized)
    ]

    def normalize_token(match):
        token = match.group(0)

        # Preserve tokens belonging to email addresses
        inside_email = any(
            match.start() < email_end
            and match.end() > email_start
            for email_start, email_end in email_spans
        )

        if inside_email:
            return token

        # Preserve ordinal dates such as 15th
        if is_valid_ordinal_token(token):
            return token

        if is_likely_leetspeak_token(token):
            return token.translate(LEET_TRANSLATION)

        return token

    normalized = TOKEN_PATTERN.sub(
        normalize_token,
        normalized,
    )

    normalized = re.sub(
        r"\s+",
        " ",
        normalized,
    ).strip()

    return normalized


def count_leetspeak_tokens(text):
    """
    Count likely leetspeak tokens while excluding normal
    dates, email addresses, technical identifiers, and encodings.
    """

    normalized = unicodedata.normalize(
        "NFKC",
        str(text),
    ).lower()

    # Record the character positions of legitimate email addresses
    email_spans = [
        match.span()
        for match in EMAIL_PATTERN.finditer(normalized)
    ]

    count = 0

    for match in TOKEN_PATTERN.finditer(normalized):
        token = match.group(0)

        # Ignore tokens that are part of an email address
        inside_email = any(
            match.start() < email_end
            and match.end() > email_start
            for email_start, email_end in email_spans
        )

        if inside_email:
            continue

        # Ignore ordinary dates such as 15th, 21st, 3rd
        if is_valid_ordinal_token(token):
            continue

        if is_likely_leetspeak_token(token):
            count += 1

    return count


def count_hex_sequences(text):
    """Count hexadecimal escape and literal sequences."""

    text = str(text)

    escaped_hex_count = len(
        HEX_ESCAPE_PATTERN.findall(text)
    )

    literal_hex_count = len(
        HEX_LITERAL_PATTERN.findall(text)
    )

    return escaped_hex_count + literal_hex_count


def count_unicode_hiding(text):
    """
    Count written Unicode escapes and actual zero-width
    characters.
    """

    text = str(text)

    written_escape_count = len(
        UNICODE_ESCAPE_PATTERN.findall(text)
    )

    zero_width_count = len(
        ZERO_WIDTH_PATTERN.findall(text)
    )

    return written_escape_count + zero_width_count