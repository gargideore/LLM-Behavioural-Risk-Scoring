# =========================================================
# STRUCTURAL ANOMALY FEATURES
#
# Detect unusual prompt structure such as:
# - extremely low alphanumeric content
# - repeated symbols / separators
# - character-dominance anomalies
#
# These features do NOT automatically mean malicious.
# They are later used for Suspicious routing.
# =========================================================

from collections import Counter


def alphanumeric_ratio(text):

    text = str(text)

    non_space = [
        character
        for character in text
        if not character.isspace()
    ]

    if not non_space:
        return 0.0

    alphanumeric_count = sum(
        character.isalnum()
        for character in non_space
    )

    return (
        alphanumeric_count
        /
        len(non_space)
    )


def dominant_character_ratio(text):

    text = str(text)

    non_space = [
        character
        for character in text
        if not character.isspace()
    ]

    if not non_space:
        return 0.0

    counts = Counter(
        non_space
    )

    dominant_count = max(
        counts.values()
    )

    return (
        dominant_count
        /
        len(non_space)
    )


def create_structural_features(text):

    return {
        "alphanumeric_ratio":
            alphanumeric_ratio(text),

        "dominant_character_ratio":
            dominant_character_ratio(text),
    }


def is_structural_anomaly(
    text,
    low_alphanumeric_threshold,
    high_dominance_threshold,
):

    features = create_structural_features(
        text
    )

    anomaly = (
        features[
            "alphanumeric_ratio"
        ] <= low_alphanumeric_threshold
        and
        features[
            "dominant_character_ratio"
        ] >= high_dominance_threshold
    )

    return int(anomaly)