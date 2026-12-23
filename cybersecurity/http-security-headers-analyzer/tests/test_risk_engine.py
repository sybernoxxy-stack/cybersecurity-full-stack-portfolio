def test_risk_level_thresholds():
    test_cases = [
        (
            [
                make_finding("WEAK", "LOW"),
            ],
            3,
            "LOW",
        ),
        (
            [
                make_finding("WEAK", "MEDIUM")
                for _ in range(5)
            ],
            40,
            "MEDIUM",
        ),
        (
            [
                make_finding("WEAK", "CRITICAL"),
                make_finding("WEAK", "HIGH"),
                make_finding("WEAK", "HIGH"),
                make_finding("WEAK", "HIGH"),
            ],
            70,
            "HIGH",
        ),
        (
            [
                make_finding("WEAK", "CRITICAL")
                for _ in range(3)
            ] + [
                make_finding("WEAK", "HIGH")
            ],
            90,
            "CRITICAL",
        ),
    ]

    for findings, expected_score, expected_level in test_cases:
        score, level = calculate_risk(findings)

        assert score == expected_score
        assert level == expected_level
