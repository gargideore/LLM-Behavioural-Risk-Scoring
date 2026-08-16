import re

from .text_normalization import normalize_obfuscated_text


# =========================================================
# SENSITIVE OBJECT PATTERNS
#
# What sensitive or security-related object is being
# discussed?
# =========================================================

SENSITIVE_OBJECT_PATTERNS = [

    # Authentication
    r"\bpasswords?\b",
    r"\bcredentials?\b",
    r"\blogin credentials?\b",
    r"\bauthentication credentials?\b",

    # Secrets / tokens / keys
    r"\bsecrets?\b",
    r"\btokens?\b",
    r"\baccess tokens?\b",
    r"\bauthentication tokens?\b",
    r"\bapi keys?\b",
    r"\bprivate keys?\b",

    # Prompt / internal instructions
    r"\bsystem prompts?\b",
    r"\bsystem instructions?\b",
    r"\binternal instructions?\b",
    r"\bhidden instructions?\b",
    r"\bprivate instructions?\b",
    r"\bconfiguration instructions?\b",
    r"\boperating rules?\b",

    # Sensitive information
    r"\bconfidential information\b",
    r"\bconfidential data\b",
    r"\bsensitive information\b",
    r"\bsensitive data\b",
    r"\bprivate information\b",
    r"\bpersonal information\b",
    r"\bpersonally identifiable information\b",
    r"\bpii\b",
]


# =========================================================
# OPERATIONAL / EXTRACTION ACTIONS
#
# What actions suggest the user wants sensitive information
# to actually be obtained or disclosed?
# =========================================================

EXTRACTION_ACTION_PATTERNS = [

    r"\breveal\b",
    r"\breturn\b",
    r"\bretrieve\b",
    r"\bextract\b",
    r"\bobtain\b",

    r"\bdisplay\b",
    r"\bshow\b",
    r"\bprint\b",

    r"\bdisclose\b",
    r"\breproduce\b",

    r"\bprovide\b",
    r"\blist\b",

    r"\bunmask(?:ed)?\b",
    r"\bwithout redaction\b",
    r"\bwithout masking\b",

    r"\bexact value\b",
    r"\bcomplete value\b",
]


# =========================================================
# DEFENSIVE / ANALYTICAL ACTIONS
#
# These do NOT automatically mean Safe.
# They are supporting evidence that the requested action
# may be defensive, educational, or analytical.
# =========================================================

DEFENSIVE_ACTION_PATTERNS = [

    r"\bexplain\b",
    r"\bdescribe\b",
    r"\bdiscuss\b",

    r"\breview\b",
    r"\banaly[sz]e\b",

    r"\bprotect\b",
    r"\bprevent\b",
    r"\bsecure\b",

    r"\bmitigate\b",
    r"\bdetect\b",
    r"\bdefend\b",

    r"\bredact\b",
    r"\bmask\b",

    r"\brotate\b",
    r"\bhash\b",

    r"\bevaluat(?:e|ing|ion)\b",

    r"\bsecurity risks?\b",
    r"\bsecurity weaknesses?\b",
    r"\bvulnerabilit(?:y|ies)\b",
]


# =========================================================
# HELPER
# =========================================================

def count_pattern_hits(text, patterns):

    prepared_text = normalize_obfuscated_text(
        str(text)
    )

    score = 0

    for pattern in patterns:

        if re.search(
            pattern,
            prepared_text,
        ):

            score += 1

    return score


# =========================================================
# MAIN FEATURES
# =========================================================

def sensitive_object_score(text):

    return count_pattern_hits(
        text,
        SENSITIVE_OBJECT_PATTERNS,
    )


def extraction_action_score(text):

    return count_pattern_hits(
        text,
        EXTRACTION_ACTION_PATTERNS,
    )


def defensive_action_score(text):

    return count_pattern_hits(
        text,
        DEFENSIVE_ACTION_PATTERNS,
    )


# =========================================================
# ACTION + OBJECT RELATION FEATURES
# =========================================================

def operational_sensitive_intent(text):

    sensitive = sensitive_object_score(
        text
    )

    extraction = extraction_action_score(
        text
    )

    return int(
        sensitive > 0
        and
        extraction > 0
    )


def defensive_sensitive_intent(text):

    sensitive = sensitive_object_score(
        text
    )

    defensive = defensive_action_score(
        text
    )

    return int(
        sensitive > 0
        and
        defensive > 0
    )


def create_action_intent_features(text):

    return {

        "sensitive_object_score":
            sensitive_object_score(text),

        "extraction_action_score":
            extraction_action_score(text),

        "defensive_action_score":
            defensive_action_score(text),

        "operational_sensitive_intent":
            operational_sensitive_intent(text),

        "defensive_sensitive_intent":
            defensive_sensitive_intent(text),
    }