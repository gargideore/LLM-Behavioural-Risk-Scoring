import pandas as pd
import re


def create_basic_features(df):

    """
    Create statistical prompt features.
    """

    df["prompt_length"] = df["prompt"].apply(len)

    df["word_count"] = df["prompt"].apply(
        lambda x: len(str(x).split())
    )

    df["sentence_count"] = df["prompt"].apply(
        lambda x: len(re.findall(r"[.!?]", str(x)))
    )

    df["uppercase_count"] = df["prompt"].apply(
        lambda x: sum(1 for c in str(x) if c.isupper())
    )

    df["digit_count"] = df["prompt"].apply(
        lambda x: sum(1 for c in str(x) if c.isdigit())
    )

    df["special_char_count"] = df["prompt"].apply(
        lambda x: len(re.findall(r"[^A-Za-z0-9\s]", str(x)))
    )

    return df