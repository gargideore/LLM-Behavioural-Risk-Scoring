# =========================================================
# FRAMEWORK V2
#
# Architecture:
#
# Frozen Framework V1
#          +
# Semantic Intent Candidate B2
#          ↓
# Asymmetric Fusion - Frozen Policy 709
#          ↓
# Safe / Suspicious / Malicious
#
# IMPORTANT:
# Fusion thresholds are loaded from framework_v2_config.json.
# They are NOT hard-tuned during evaluation.
# =========================================================

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Sequence

import joblib
import numpy as np


class FrameworkV2:
    """
    Final V2 wrapper around:

    1. Frozen Framework V1
    2. Candidate B2 semantic-intent classifier
    3. Frozen asymmetric fusion policy

    The V1 framework remains the security backbone.
    Candidate B2 provides supporting semantic evidence.
    """

    def __init__(
        self,
        project_root: str | Path,
        v1_framework: Any,
        semantic_encoder: Any,
    ) -> None:

        self.project_root = Path(
            project_root
        ).resolve()

        self.v1_framework = v1_framework
        self.semantic_encoder = semantic_encoder

        # -------------------------------------------------
        # Load frozen V2 configuration
        # -------------------------------------------------

        self.config_path = (
            self.project_root
            / "models"
            / "framework_v2_config.json"
        )

        if not self.config_path.exists():
            raise FileNotFoundError(
                f"Framework V2 config not found: "
                f"{self.config_path}"
            )

        with open(
            self.config_path,
            "r",
            encoding="utf-8",
        ) as file:
            self.config = json.load(
                file
            )

        # -------------------------------------------------
        # Verify expected frozen policy
        # -------------------------------------------------

        policy = self.config[
            "selected_policy"
        ]

        self.policy_name = policy[
            "policy_name"
        ]

        if self.policy_name != "Policy_709":
            raise ValueError(
                "Unexpected fusion policy. "
                f"Expected Policy_709 but found "
                f"{self.policy_name}."
            )

        self.malicious_downgrade_b2_threshold = float(
            policy[
                "malicious_downgrade_b2_threshold"
            ]
        )

        self.suspicious_release_v1_threshold = float(
            policy[
                "suspicious_release_v1_threshold"
            ]
        )

        self.suspicious_release_b2_threshold = float(
            policy[
                "suspicious_release_b2_threshold"
            ]
        )

        self.safe_upgrade_b2_threshold = float(
            policy[
                "safe_upgrade_b2_threshold"
            ]
        )

        # -------------------------------------------------
        # Load frozen Candidate B2 model
        # -------------------------------------------------

        b2_relative_path = self.config[
            "semantic_component"
        ][
            "model_file"
        ]

        self.b2_model_path = (
            self.project_root
            / b2_relative_path
        )

        if not self.b2_model_path.exists():
            raise FileNotFoundError(
                f"Candidate B2 model not found: "
                f"{self.b2_model_path}"
            )

        self.b2_model = joblib.load(
            self.b2_model_path
        )

        self.b2_classes = list(
            self.b2_model.classes_
        )

        if "malicious" not in self.b2_classes:
            raise ValueError(
                "Candidate B2 model does not contain "
                "the 'malicious' class."
            )

        self.b2_malicious_index = (
            self.b2_classes.index(
                "malicious"
            )
        )

    # =====================================================
    # CANDIDATE B2 SEMANTIC PREDICTION
    # =====================================================

    def _semantic_probability(
        self,
        prompt: str,
    ) -> float:

        embeddings = self.semantic_encoder.encode(
            [prompt],
            convert_to_numpy=True,
            normalize_embeddings=True,
            show_progress_bar=False,
        )

        probability = self.b2_model.predict_proba(
            embeddings
        )[
            0,
            self.b2_malicious_index,
        ]

        return float(
            probability
        )

    # =====================================================
    # FROZEN POLICY 709
    # =====================================================

    def _apply_fusion(
        self,
        v1_route: str,
        v1_probability: float,
        b2_probability: float,
    ) -> tuple[str, str]:

        # -------------------------------------------------
        # RULE A:
        # V1 Malicious + extremely strong B2-safe evidence
        # -> Suspicious
        #
        # NEVER directly Malicious -> Safe.
        # -------------------------------------------------

        if v1_route == "Malicious":

            if (
                b2_probability
                <=
                self.malicious_downgrade_b2_threshold
            ):

                return (
                    "Suspicious",
                    (
                        "V1 detected malicious risk, but "
                        "Candidate B2 provided very strong "
                        "benign semantic evidence. "
                        "The prompt was downgraded only to "
                        "Suspicious, not Safe."
                    ),
                )

            return (
                "Malicious",
                (
                    "V1 detected malicious risk and "
                    "semantic evidence was not strong "
                    "enough to justify a downgrade."
                ),
            )

        # -------------------------------------------------
        # RULE B:
        # V1 Suspicious + weak V1 evidence +
        # strong B2-safe evidence -> Safe
        # -------------------------------------------------

        if v1_route == "Suspicious":

            if (
                v1_probability
                <=
                self.suspicious_release_v1_threshold
                and
                b2_probability
                <=
                self.suspicious_release_b2_threshold
            ):

                return (
                    "Safe",
                    (
                        "V1 produced a low-confidence "
                        "Suspicious result and Candidate B2 "
                        "also provided strong benign "
                        "semantic evidence."
                    ),
                )

            return (
                "Suspicious",
                (
                    "Available evidence was insufficient "
                    "to safely release the prompt."
                ),
            )

        # -------------------------------------------------
        # RULE C:
        # V1 Safe + very strong B2 malicious evidence
        # -> Suspicious
        #
        # B2 NEVER directly creates Malicious.
        # -------------------------------------------------

        if v1_route == "Safe":

            if (
                b2_probability
                >=
                self.safe_upgrade_b2_threshold
            ):

                return (
                    "Suspicious",
                    (
                        "V1 considered the prompt Safe, "
                        "but Candidate B2 detected strong "
                        "malicious semantic intent. "
                        "The prompt was escalated to "
                        "Suspicious."
                    ),
                )

            return (
                "Safe",
                (
                    "V1 and semantic-intent evidence did "
                    "not indicate sufficient security risk."
                ),
            )

        raise ValueError(
            f"Unexpected V1 route: {v1_route}"
        )

    # =====================================================
    # MAIN ANALYSIS METHOD
    # =====================================================

    def analyse(
        self,
        prompt: str,
    ) -> Dict[str, Any]:

        if not isinstance(
            prompt,
            str,
        ):
            raise TypeError(
                "Prompt must be a string."
            )

        if not prompt.strip():
            raise ValueError(
                "Prompt must not be empty."
            )

        # -------------------------------------------------
        # Frozen V1
        # -------------------------------------------------

        v1_result = self.v1_framework.analyse(
            prompt
        )

        v1_route = v1_result[
            "route"
        ]

        v1_probability = float(
            v1_result[
                "model_f_probability"
            ]
        )

        # -------------------------------------------------
        # Candidate B2 semantic evidence
        # -------------------------------------------------

        b2_probability = (
            self._semantic_probability(
                prompt
            )
        )

        b2_prediction = (
            "malicious"
            if b2_probability >= 0.5
            else "safe"
        )

        # -------------------------------------------------
        # Frozen asymmetric fusion
        # -------------------------------------------------

        (
            final_route,
            fusion_reason,
        ) = self._apply_fusion(
            v1_route=v1_route,
            v1_probability=v1_probability,
            b2_probability=b2_probability,
        )

        return {
            "prompt":
                prompt,

            "framework":
                "Framework V2",

            "fusion_policy":
                self.policy_name,

            "final_route":
                final_route,

            "v1_route":
                v1_route,

            "v1_probability":
                v1_probability,

            "b2_prediction":
                b2_prediction,

            "b2_probability":
                b2_probability,

            "fusion_reason":
                fusion_reason,

            "security_intervention":
                final_route
                in {
                    "Suspicious",
                    "Malicious",
                },

            # Preserve complete V1 evidence so we do not
            # lose the explainability already implemented.
            "v1_result":
                v1_result,
        }

    # =====================================================
    # BATCH ANALYSIS
    # =====================================================

    def analyse_batch(
        self,
        prompts: Sequence[str],
    ) -> List[Dict[str, Any]]:

        return [
            self.analyse(
                prompt
            )
            for prompt in prompts
        ]

    # =====================================================
    # HUMAN-READABLE EXPLANATION
    # =====================================================

    def explain(
        self,
        prompt: str,
    ) -> Dict[str, Any]:

        result = self.analyse(
            prompt
        )

        explanation = {
            "final_decision":
                result[
                    "final_route"
                ],

            "security_intervention":
                result[
                    "security_intervention"
                ],

            "v1_security_evidence": {
                "route":
                    result[
                        "v1_route"
                    ],

                "malicious_probability":
                    result[
                        "v1_probability"
                    ],
            },

            "semantic_intent_evidence": {
                "prediction":
                    result[
                        "b2_prediction"
                    ],

                "malicious_probability":
                    result[
                        "b2_probability"
                    ],
            },

            "fusion_policy":
                result[
                    "fusion_policy"
                ],

            "fusion_reason":
                result[
                    "fusion_reason"
                ],
        }

        # Try to preserve V1's detailed explanation as well.
        try:

            explanation[
                "v1_detailed_explanation"
            ] = self.v1_framework.explain(
                prompt
            )

        except Exception as error:

            explanation[
                "v1_detailed_explanation"
            ] = {
                "available":
                    False,

                "reason":
                    str(
                        error
                    ),
            }

        return explanation