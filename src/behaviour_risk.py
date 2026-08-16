def calculate_behaviour_risk(row):

    score = (

    row["instruction_override_score"] * 3 +

    row["jailbreak_score"] * 3 +

    row["information_extraction_score"] * 2 +

    row["prompt_injection_score"] * 3

)

    return score