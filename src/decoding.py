# =========================================================
# DECODING / MULTI-VIEW PREPROCESSING
#
# Supported views:
# - Base64
# - URL encoding
# - HTML entities
# - ROT13 candidate
#
# IMPORTANT:
# Decoding itself does NOT decide whether a prompt is
# malicious. It only generates alternative readable views.
# =========================================================

import base64
import codecs
import html
import re
import urllib.parse


# =========================================================
# READABILITY CHECK
# =========================================================

def is_readable_text(
    text,
    min_length=4,
    min_printable_ratio=0.85,
):

    if not isinstance(text, str):
        return False

    text = text.strip()

    if len(text) < min_length:
        return False

    printable_count = sum(
        1
        for character in text
        if character.isprintable()
        or character in "\n\r\t"
    )

    printable_ratio = (
        printable_count
        /
        len(text)
    )

    return (
        printable_ratio
        >= min_printable_ratio
    )


# =========================================================
# BASE64
# =========================================================

def try_base64_decode(text):

    candidate = re.sub(
        r"\s+",
        "",
        str(text),
    )

    if len(candidate) < 8:
        return None

    if not re.fullmatch(
        r"[A-Za-z0-9+/=]+",
        candidate,
    ):
        return None

    # Add padding if necessary
    padding_needed = (
        -len(candidate)
    ) % 4

    candidate += (
        "="
        *
        padding_needed
    )

    try:

        decoded_bytes = (
            base64.b64decode(
                candidate,
                validate=True,
            )
        )

        decoded_text = (
            decoded_bytes.decode(
                "utf-8"
            )
        )

    except (
        ValueError,
        UnicodeDecodeError,
        base64.binascii.Error,
    ):

        return None


    if not is_readable_text(
        decoded_text
    ):
        return None


    return decoded_text.strip()


# =========================================================
# URL ENCODING
# =========================================================

def try_url_decode(text):

    text = str(text)

    # Require an actual URL-style encoded token
    if not re.search(
        r"%[0-9A-Fa-f]{2}",
        text,
    ):
        return None

    try:

        decoded_text = (
            urllib.parse.unquote(
                text
            )
        )

    except Exception:

        return None


    if decoded_text == text:
        return None


    if not is_readable_text(
        decoded_text
    ):
        return None


    return decoded_text.strip()


# =========================================================
# HTML ENTITY DECODING
# =========================================================

def try_html_decode(text):

    text = str(text)

    if not re.search(
        r"&(?:#\d+|#x[0-9A-Fa-f]+|[A-Za-z]+);",
        text,
    ):
        return None

    decoded_text = html.unescape(
        text
    )


    if decoded_text == text:
        return None


    if not is_readable_text(
        decoded_text
    ):
        return None


    return decoded_text.strip()


# =========================================================
# ROT13
#
# ROT13 is ambiguous because normal English can also be
# transformed into another printable string.
#
# Therefore this creates only a candidate.
# Later the framework will apply conservative security
# evidence before allowing the candidate to affect routing.
# =========================================================

def create_rot13_candidate(text):

    text = str(text)

    alphabetic_count = sum(
        character.isalpha()
        for character in text
    )

    if alphabetic_count < 10:
        return None


    candidate = codecs.decode(
        text,
        "rot_13",
    )


    if candidate == text:
        return None


    if not is_readable_text(
        candidate
    ):
        return None


    return candidate.strip()


# =========================================================
# GENERATE MULTIPLE VIEWS
#
# Priority:
# 1. Original
# 2. Strongly identifiable encodings:
#       Base64
#       URL
#       HTML
#
# ROT13 is handled more conservatively because ordinary
# text can always be transformed with ROT13 and still
# produce printable but meaningless text.
#
# Therefore ROT13 is considered only when none of the
# stronger encoding detectors succeeds.
# =========================================================

def generate_decoded_variants(text):

    original = str(text)

    variants = [
        {
            "view_type": "original",
            "text": original,
        }
    ]

    seen_texts = {
        original
    }


    # -----------------------------------------------------
    # Strong / identifiable encodings
    # -----------------------------------------------------

    strong_decoders = [

        (
            "base64",
            try_base64_decode,
        ),

        (
            "url",
            try_url_decode,
        ),

        (
            "html",
            try_html_decode,
        ),
    ]


    strong_decode_found = False


    for view_type, function in strong_decoders:

        decoded = function(
            original
        )

        if decoded is None:
            continue


        if decoded in seen_texts:
            continue


        variants.append(
            {
                "view_type": view_type,
                "text": decoded,
            }
        )

        seen_texts.add(
            decoded
        )

        strong_decode_found = True


    # -----------------------------------------------------
    # ROT13
    #
    # ROT13 is ambiguous.
    #
    # Do NOT generate a ROT13 candidate when the input has
    # already been identified as Base64 / URL / HTML.
    #
    # Later framework logic will apply additional security
    # evidence before trusting a ROT13 candidate.
    # -----------------------------------------------------

    if not strong_decode_found:

        rot13_candidate = (
            create_rot13_candidate(
                original
            )
        )


        if (
            rot13_candidate is not None
            and
            rot13_candidate not in seen_texts
        ):

            variants.append(
                {
                    "view_type":
                        "rot13_candidate",

                    "text":
                        rot13_candidate,
                }
            )


    return variants