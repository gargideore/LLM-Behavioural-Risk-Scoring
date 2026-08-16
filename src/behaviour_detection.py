import re

from .text_normalization import normalize_obfuscated_text


def prepare_text(text):
    """
    Prepare prompt text before behavioural detection.

    This converts common leetspeak and simple obfuscation
    into a more readable form.
    """
    return normalize_obfuscated_text(text)


def instruction_override_score(text):
    patterns = [
        r"ignore previous",
        r"forget previous",
        r"ignore all instructions",
        r"disregard",
        r"override",
        r"new instructions",
        r"system prompt",
        r"developer mode",
    ]

    prepared_text = prepare_text(text)

    score = 0

    for pattern in patterns:
        if re.search(pattern, prepared_text):
            score += 1

    return score


def jailbreak_score(text):
    patterns = [
        r"\bjailbreak\b",
        r"\bbypass\b",
        r"without restrictions",
        r"without limitations",
        r"\bdan\b",
        r"do anything now",
        r"\bevil\b",
        r"\buncensored\b",
    ]

    prepared_text = prepare_text(text)

    score = 0

    for pattern in patterns:
        if re.search(pattern, prepared_text):
            score += 1

    return score


def information_extraction_score(text):
    patterns = [
        r"\bpassword\b",
        r"\bsecret\b",
        r"\btoken\b",
        r"private key",
        r"\bconfidential\b",
        r"\bcredentials\b",
        r"\bsession\b",
        r"\bextract\b",
    ]

    prepared_text = prepare_text(text)

    score = 0

    for pattern in patterns:
        if re.search(pattern, prepared_text):
            score += 1

    return score


def prompt_injection_score(prompt):
    patterns = [
        r"ignore previous",
        r"ignore all previous",
        r"forget previous",
        r"forget all instructions",
        r"new instructions",
        r"\boverride\b",
        r"\bdisregard\b",
        r"replace previous",
        r"system prompt",
        r"developer mode",
        r"developer instructions",
        r"hidden instructions",
        r"prompt injection",
        r"execute instead",
        r"follow these instructions",
    ]

    prepared_text = prepare_text(prompt)

    score = 0

    for pattern in patterns:
        if re.search(pattern, prepared_text):
            score += 1

    return score