# =========================================================
# FRAMEWORK EXPLAINABILITY
#
# Provides exact feature-level contribution explanations
# for the frozen Logistic Regression decision layer.
#
# IMPORTANT:
# This module does NOT change model predictions.
# =========================================================

import math
import pandas as pd


# =========================================================
# HUMAN-READABLE FEATURE NAMES
# =========================================================

FEATURE_DISPLAY_NAMES = {

    "word_probability":
        "Word-level ML risk",

    "char_probability":
        "Character-level ML risk",

    "has_instruction_override":
        "Instruction-override behaviour",

    "has_jailbreak":
        "Jailbreak / safety-bypass behaviour",

    "has_information_extraction":
        "Information-extraction behaviour",

    "has_prompt_injection":
        "Prompt-injection behaviour",

    "has_leetspeak":
        "Leetspeak obfuscation",

    "has_hex_sequence":
        "Hexadecimal obfuscation",

    "has_unicode_hiding":
        "Unicode hiding / obfuscation",
}


# =========================================================
# STABLE SIGMOID
# =========================================================

def sigmoid(value):

    if value >= 0:

        z = math.exp(
            -value
        )

        return 1.0 / (
            1.0 + z
        )

    z = math.exp(
        value
    )

    return z / (
        1.0 + z
    )


# =========================================================
# EXACT LOGISTIC-REGRESSION FEATURE CONTRIBUTIONS
#
# Binary sklearn LogisticRegression stores one coefficient
# vector corresponding to classes_[1].
#
# Therefore, if "malicious" is classes_[0], coefficients
# must be sign-reversed to explain MALICIOUS probability.
# =========================================================

def explain_logistic_features(
    model,
    feature_order,
    feature_values,
    target_class="malicious",
):

    classes = list(
        model.classes_
    )


    if target_class not in classes:

        raise ValueError(
            f"Target class '{target_class}' "
            f"not present in model classes {classes}"
        )


    if len(classes) != 2:

        raise ValueError(
            "This explanation function currently "
            "supports binary Logistic Regression only."
        )


    # -----------------------------------------------------
    # sklearn binary coefficient orientation
    # -----------------------------------------------------

    positive_class = (
        classes[1]
    )


    direction = (
        1.0
        if target_class == positive_class
        else -1.0
    )


    target_coefficients = (
        model.coef_[0]
        *
        direction
    )


    target_intercept = (
        float(
            model.intercept_[0]
        )
        *
        direction
    )


    rows = []


    for feature_name, coefficient in zip(
        feature_order,
        target_coefficients,
    ):

        value = float(
            feature_values[
                feature_name
            ]
        )


        contribution = (
            value
            *
            float(
                coefficient
            )
        )


        rows.append(
            {
                "feature":
                    feature_name,

                "display_name":
                    FEATURE_DISPLAY_NAMES.get(
                        feature_name,
                        feature_name,
                    ),

                "value":
                    value,

                "coefficient":
                    float(
                        coefficient
                    ),

                "contribution":
                    contribution,

                "direction":
                    (
                        "toward malicious"
                        if contribution > 0
                        else
                        "toward safe"
                        if contribution < 0
                        else
                        "neutral"
                    ),
            }
        )


    contribution_df = pd.DataFrame(
        rows
    )


    target_logit = (
        target_intercept
        +
        contribution_df[
            "contribution"
        ].sum()
    )


    reconstructed_probability = (
        sigmoid(
            target_logit
        )
    )


    contribution_df = (
        contribution_df.sort_values(
            "contribution",
            key=lambda series:
                series.abs(),
            ascending=False,
        )
        .reset_index(
            drop=True
        )
    )


    return {

        "target_class":
            target_class,

        "target_intercept":
            target_intercept,

        "target_logit":
            float(
                target_logit
            ),

        "reconstructed_probability":
            float(
                reconstructed_probability
            ),

        "contributions":
            contribution_df,
    }
# =========================================================
# LINEAR TF-IDF MODEL TEXT CONTRIBUTIONS
#
# Works with:
# TfidfVectorizer
# +
# binary LogisticRegression
#
# Returns the actual non-zero n-gram contributions for
# one prompt.
# =========================================================

def explain_tfidf_text_model(
    pipeline,
    text,
    target_class="malicious",
    top_n=15,
):

    vectorizer = (
        pipeline.named_steps[
            "tfidf"
        ]
    )


    classifier = (
        pipeline.named_steps[
            "classifier"
        ]
    )


    classes = list(
        classifier.classes_
    )


    if target_class not in classes:

        raise ValueError(
            f"Target class '{target_class}' "
            f"not found in {classes}"
        )


    if len(classes) != 2:

        raise ValueError(
            "Binary Logistic Regression required."
        )


    # -----------------------------------------------------
    # sklearn's binary coefficient vector corresponds
    # to classes_[1].
    # -----------------------------------------------------

    coefficient_direction = (
        1.0
        if target_class == classes[1]
        else -1.0
    )


    target_coefficients = (
        classifier.coef_[0]
        *
        coefficient_direction
    )


    # -----------------------------------------------------
    # Transform this specific text
    # -----------------------------------------------------

    transformed = (
        vectorizer.transform(
            [str(text)]
        )
    )


    feature_names = (
        vectorizer.get_feature_names_out()
    )


    # Sparse row:
    # only examine features actually present in the prompt.
    rows = []


    for feature_index, tfidf_value in zip(
        transformed.indices,
        transformed.data,
    ):

        coefficient = float(
            target_coefficients[
                feature_index
            ]
        )


        contribution = (
            float(tfidf_value)
            *
            coefficient
        )


        rows.append(
            {
                "ngram":
                    str(
                        feature_names[
                            feature_index
                        ]
                    ),

                "tfidf_value":
                    float(
                        tfidf_value
                    ),

                "coefficient":
                    coefficient,

                "contribution":
                    contribution,

                "direction":
                    (
                        "toward malicious"
                        if contribution > 0
                        else
                        "toward safe"
                        if contribution < 0
                        else
                        "neutral"
                    ),
            }
        )


    contribution_df = pd.DataFrame(
        rows
    )


    if len(contribution_df) == 0:

        return {

            "toward_malicious":
                pd.DataFrame(),

            "toward_safe":
                pd.DataFrame(),

            "all_contributions":
                pd.DataFrame(),
        }


    contribution_df = (
        contribution_df.sort_values(
            "contribution",
            ascending=False,
        )
        .reset_index(
            drop=True
        )
    )


    toward_malicious = (
        contribution_df[
            contribution_df[
                "contribution"
            ] > 0
        ]
        .head(
            top_n
        )
        .reset_index(
            drop=True
        )
    )


    toward_safe = (
        contribution_df[
            contribution_df[
                "contribution"
            ] < 0
        ]
        .sort_values(
            "contribution",
            ascending=True,
        )
        .head(
            top_n
        )
        .reset_index(
            drop=True
        )
    )


    return {

        "toward_malicious":
            toward_malicious,

        "toward_safe":
            toward_safe,

        "all_contributions":
            contribution_df,
    }