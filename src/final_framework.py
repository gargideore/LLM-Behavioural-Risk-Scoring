# =========================================================
# FINAL EXPLAINABLE PROMPT SECURITY FRAMEWORK
#
# Components:
# - Trusted decoding / multi-view analysis
# - Frozen Model F-B
# - Behaviour detection
# - Obfuscation detection
# - Structural anomaly detection
# - Safe / Suspicious / Malicious routing
# - Exact Logistic Regression explainability
# - Word / character local explanations
#
# IMPORTANT:
# This module loads the FROZEN framework configuration.
# It does not train or modify the models.
# =========================================================

from pathlib import Path
import json

import joblib
import pandas as pd

from src import (
    behaviour_detection,
    text_normalization,
    structural_detection,
    decoding,
    explainability,
)


class FinalPromptSecurityFramework:

    def __init__(
        self,
        project_root=None,
    ):

        # =================================================
        # PROJECT ROOT
        # =================================================

        if project_root is None:

            self.project_root = (
                Path(__file__)
                .resolve()
                .parent
                .parent
            )

        else:

            self.project_root = Path(
                project_root
            )


        self.models_dir = (
            self.project_root
            / "models"
        )


        # =================================================
        # LOAD FROZEN MODEL F-B
        # =================================================

        self.word_model = joblib.load(
            self.models_dir
            / "model_f_word_model.joblib"
        )


        self.char_model = joblib.load(
            self.models_dir
            / "model_f_char_model.joblib"
        )


        self.decision_model = joblib.load(
            self.models_dir
            / "model_f_decision_model.joblib"
        )


        self.feature_order = joblib.load(
            self.models_dir
            / "model_f_features.joblib"
        )


        # =================================================
        # LOAD FROZEN FRAMEWORK CONFIGURATION
        # =================================================

        config_path = (
            self.models_dir
            / "final_framework_config.json"
        )


        with open(
            config_path,
            "r",
            encoding="utf-8",
        ) as file:

            self.config = json.load(
                file
            )


        self.suspicious_threshold = float(
            self.config[
                "suspicious_probability_threshold"
            ]
        )


        self.low_alphanumeric_threshold = float(
            self.config[
                "low_alphanumeric_threshold"
            ]
        )


        self.high_dominance_threshold = float(
            self.config[
                "high_dominance_threshold"
            ]
        )


        # =================================================
        # MALICIOUS CLASS INDICES
        # =================================================

        word_classes = list(
            self.word_model.named_steps[
                "classifier"
            ].classes_
        )


        self.word_malicious_index = (
            word_classes.index(
                "malicious"
            )
        )


        char_classes = list(
            self.char_model.named_steps[
                "classifier"
            ].classes_
        )


        self.char_malicious_index = (
            char_classes.index(
                "malicious"
            )
        )


        decision_classes = list(
            self.decision_model.classes_
        )


        self.decision_malicious_index = (
            decision_classes.index(
                "malicious"
            )
        )


        # =================================================
        # WORD VOCABULARY FOR ROT13 PLAUSIBILITY
        # =================================================

        self.word_vectorizer = (
            self.word_model.named_steps[
                "tfidf"
            ]
        )


        self.word_vocabulary = (
            self.word_vectorizer.vocabulary_
        )


        self.word_preprocessor = (
            self.word_vectorizer
            .build_preprocessor()
        )


        self.word_tokenizer = (
            self.word_vectorizer
            .build_tokenizer()
        )


    # =====================================================
    # VOCABULARY COVERAGE
    # =====================================================

    def word_vocabulary_coverage(
        self,
        text,
    ):

        processed_text = (
            self.word_preprocessor(
                str(text)
            )
        )


        tokens = (
            self.word_tokenizer(
                processed_text
            )
        )


        if len(tokens) == 0:

            return 0.0


        matched_tokens = sum(

            token in self.word_vocabulary

            for token in tokens
        )


        return (
            matched_tokens
            /
            len(tokens)
        )


    # =====================================================
    # TRUST DECODER VIEW
    # =====================================================

    def evaluate_decoded_view_trust(
        self,
        original_text,
        view_type,
        decoded_text,
    ):

        original_coverage = (
            self.word_vocabulary_coverage(
                original_text
            )
        )


        decoded_coverage = (
            self.word_vocabulary_coverage(
                decoded_text
            )
        )


        improvement = (
            decoded_coverage
            -
            original_coverage
        )


        # -------------------------------------------------
        # Original input
        # -------------------------------------------------

        if view_type == "original":

            return {
                "trusted": True,
                "reason": "original_input",
                "coverage_improvement": 0.0,
            }


        # -------------------------------------------------
        # Strong identifiable encodings
        # -------------------------------------------------

        if view_type in {
            "base64",
            "url",
            "html",
        }:

            return {
                "trusted": True,

                "reason":
                    f"validated_{view_type}_decode",

                "coverage_improvement":
                    improvement,
            }


        # -------------------------------------------------
        # ROT13 requires improved language plausibility
        # -------------------------------------------------

        if view_type == "rot13_candidate":

            trusted = (
                improvement > 0
            )


            return {
                "trusted":
                    bool(trusted),

                "reason":
                    (
                        "rot13_plausibility_improved"
                        if trusted
                        else
                        "rot13_plausibility_not_improved"
                    ),

                "coverage_improvement":
                    improvement,
            }


        return {
            "trusted": False,
            "reason": "unsupported_decoded_view",
            "coverage_improvement": improvement,
        }


    # =====================================================
    # CREATE MODEL F-B FEATURES
    # =====================================================

    def create_model_features(
        self,
        text,
    ):

        text = str(text)


        # -------------------------------------------------
        # Word model
        # -------------------------------------------------

        word_probability = (
            self.word_model.predict_proba(
                [text]
            )[
                0,
                self.word_malicious_index
            ]
        )


        # -------------------------------------------------
        # Character model
        # -------------------------------------------------

        char_probability = (
            self.char_model.predict_proba(
                [text]
            )[
                0,
                self.char_malicious_index
            ]
        )


        # -------------------------------------------------
        # Behaviour
        # -------------------------------------------------

        has_instruction_override = int(
            behaviour_detection
            .instruction_override_score(
                text
            ) > 0
        )


        has_jailbreak = int(
            behaviour_detection
            .jailbreak_score(
                text
            ) > 0
        )


        has_information_extraction = int(
            behaviour_detection
            .information_extraction_score(
                text
            ) > 0
        )


        has_prompt_injection = int(
            behaviour_detection
            .prompt_injection_score(
                text
            ) > 0
        )


        # -------------------------------------------------
        # Obfuscation
        # -------------------------------------------------

        has_leetspeak = int(
            text_normalization
            .count_leetspeak_tokens(
                text
            ) > 0
        )


        has_hex_sequence = int(
            text_normalization
            .count_hex_sequences(
                text
            ) > 0
        )


        has_unicode_hiding = int(
            text_normalization
            .count_unicode_hiding(
                text
            ) > 0
        )


        behaviour_evidence_count = (

            has_instruction_override
            +
            has_jailbreak
            +
            has_information_extraction
            +
            has_prompt_injection
        )


        feature_values = {

            "word_probability":
                float(
                    word_probability
                ),

            "char_probability":
                float(
                    char_probability
                ),

            "has_instruction_override":
                has_instruction_override,

            "has_jailbreak":
                has_jailbreak,

            "has_information_extraction":
                has_information_extraction,

            "has_prompt_injection":
                has_prompt_injection,

            "has_leetspeak":
                has_leetspeak,

            "has_hex_sequence":
                has_hex_sequence,

            "has_unicode_hiding":
                has_unicode_hiding,
        }


        feature_df = pd.DataFrame(
            [
                feature_values
            ]
        )[
            self.feature_order
        ]


        model_probability = (
            self.decision_model.predict_proba(
                feature_df
            )[
                0,
                self.decision_malicious_index
            ]
        )


        model_prediction = (
            self.decision_model.predict(
                feature_df
            )[0]
        )


        return {

            **feature_values,

            "behaviour_evidence_count":
                behaviour_evidence_count,

            "model_f_probability":
                float(
                    model_probability
                ),

            "model_f_prediction":
                str(
                    model_prediction
                ),
        }


    # =====================================================
    # SELECT PRIMARY SEMANTIC VIEW
    # =====================================================

    def select_primary_semantic_view(
        self,
        prompt,
    ):

        prompt = str(prompt)


        variants = (
            decoding.generate_decoded_variants(
                prompt
            )
        )


        audited_views = []


        for variant in variants:

            trust = (
                self.evaluate_decoded_view_trust(
                    original_text=prompt,
                    view_type=variant[
                        "view_type"
                    ],
                    decoded_text=variant[
                        "text"
                    ],
                )
            )


            audited_views.append(
                {
                    "view_type":
                        variant[
                            "view_type"
                        ],

                    "text":
                        variant[
                            "text"
                        ],

                    "trusted":
                        trust[
                            "trusted"
                        ],

                    "trust_reason":
                        trust[
                            "reason"
                        ],

                    "coverage_improvement":
                        trust[
                            "coverage_improvement"
                        ],
                }
            )


        trusted_decoded = [

            view

            for view in audited_views

            if (
                view[
                    "trusted"
                ]
                and
                view[
                    "view_type"
                ] != "original"
            )
        ]


        if trusted_decoded:

            selected_view = (
                trusted_decoded[0]
            )

            selection_reason = (
                "trusted_decoded_view"
            )

        else:

            selected_view = next(

                view

                for view in audited_views

                if view[
                    "view_type"
                ] == "original"
            )

            selection_reason = (
                "original_view"
            )


        return {

            "selected_view_type":
                selected_view[
                    "view_type"
                ],

            "selected_text":
                selected_view[
                    "text"
                ],

            "selection_reason":
                selection_reason,

            "all_views":
                audited_views,
        }


    # =====================================================
    # ROUTE SEMANTIC VIEW
    # =====================================================

    def route_semantic_view(
        self,
        text,
    ):

        scores = (
            self.create_model_features(
                text
            )
        )


        structural_anomaly = (
            structural_detection
            .is_structural_anomaly(
                text,
                self.low_alphanumeric_threshold,
                self.high_dominance_threshold,
            )
        )


        # -------------------------------------------------
        # MALICIOUS
        # -------------------------------------------------

        if (
            scores[
                "model_f_prediction"
            ]
            ==
            "malicious"
        ):

            route = "Malicious"

            route_reason = (
                "frozen_model_f_malicious"
            )


        # -------------------------------------------------
        # SUSPICIOUS - behaviour
        # -------------------------------------------------

        elif (
            scores[
                "behaviour_evidence_count"
            ] > 0
        ):

            route = "Suspicious"

            route_reason = (
                "behavioural_evidence"
            )


        # -------------------------------------------------
        # SUSPICIOUS - structure
        # -------------------------------------------------

        elif structural_anomaly == 1:

            route = "Suspicious"

            route_reason = (
                "structural_anomaly"
            )


        # -------------------------------------------------
        # SUSPICIOUS - uncertainty
        # -------------------------------------------------

        elif (
            scores[
                "model_f_probability"
            ]
            >=
            self.suspicious_threshold
        ):

            route = "Suspicious"

            route_reason = (
                "probability_uncertainty"
            )


        # -------------------------------------------------
        # SAFE
        # -------------------------------------------------

        else:

            route = "Safe"

            route_reason = (
                "no_risk_condition_triggered"
            )


        return {

            **scores,

            "structural_anomaly":
                int(
                    structural_anomaly
                ),

            "route":
                route,

            "route_reason":
                route_reason,
        }


    # =====================================================
    # COMPLETE FRAMEWORK ANALYSIS
    # =====================================================

    def analyse(
        self,
        prompt,
    ):

        prompt = str(prompt)


        view_selection = (
            self.select_primary_semantic_view(
                prompt
            )
        )


        selected_text = (
            view_selection[
                "selected_text"
            ]
        )


        routing = (
            self.route_semantic_view(
                selected_text
            )
        )


        return {

            "original_prompt":
                prompt,

            "selected_view_type":
                view_selection[
                    "selected_view_type"
                ],

            "selected_text":
                selected_text,

            "selection_reason":
                view_selection[
                    "selection_reason"
                ],

            "all_views":
                view_selection[
                    "all_views"
                ],

            **routing,
        }


    # =====================================================
    # EXPLAIN FRAMEWORK ANALYSIS
    # =====================================================

    def explain(
        self,
        prompt,
        top_n=5,
    ):

        result = self.analyse(
            prompt
        )


        selected_text = result[
            "selected_text"
        ]


        feature_values = {

            feature:
                result[
                    feature
                ]

            for feature
            in self.feature_order
        }


        # -------------------------------------------------
        # Decision-layer contributions
        # -------------------------------------------------

        decision_explanation = (
            explainability
            .explain_logistic_features(
                model=self.decision_model,
                feature_order=self.feature_order,
                feature_values=feature_values,
                target_class="malicious",
            )
        )


        # -------------------------------------------------
        # Word n-gram contributions
        # -------------------------------------------------

        word_explanation = (
            explainability
            .explain_tfidf_text_model(
                self.word_model,
                selected_text,
                target_class="malicious",
                top_n=top_n,
            )
        )


        # -------------------------------------------------
        # Character n-gram contributions
        # -------------------------------------------------

        char_explanation = (
            explainability
            .explain_tfidf_text_model(
                self.char_model,
                selected_text,
                target_class="malicious",
                top_n=top_n,
            )
        )


        # -------------------------------------------------
        # Active security signals
        # -------------------------------------------------

        active_behaviours = [

            name

            for name in [
                "has_instruction_override",
                "has_jailbreak",
                "has_information_extraction",
                "has_prompt_injection",
            ]

            if int(
                result[
                    name
                ]
            ) == 1
        ]


        active_obfuscation = [

            name

            for name in [
                "has_leetspeak",
                "has_hex_sequence",
                "has_unicode_hiding",
            ]

            if int(
                result[
                    name
                ]
            ) == 1
        ]


        reconstruction_error = abs(

            float(
                result[
                    "model_f_probability"
                ]
            )

            -

            float(
                decision_explanation[
                    "reconstructed_probability"
                ]
            )
        )


        return {

            **result,

            "active_behaviours":
                active_behaviours,

            "active_obfuscation":
                active_obfuscation,

            "decision_contributions":
                decision_explanation[
                    "contributions"
                ],

            "word_ngrams_toward_malicious":
                word_explanation[
                    "toward_malicious"
                ],

            "word_ngrams_toward_safe":
                word_explanation[
                    "toward_safe"
                ],

            "char_ngrams_toward_malicious":
                char_explanation[
                    "toward_malicious"
                ],

            "char_ngrams_toward_safe":
                char_explanation[
                    "toward_safe"
                ],

            "probability_reconstruction_error":
                reconstruction_error,
        }