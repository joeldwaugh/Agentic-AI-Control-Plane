"""Dynamic skill-detonation harness for Proofthread.

A skill is SKILL.md plus any scripts it ships. The harness runs the skill in a
disposable container, records tool calls and kernel actions, and grades the
trace against the skill's Tool Card. A clean run lowers risk. It does not
prove the skill is safe.
"""

SCHEMA_VERSION = "0.1.0"
EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_ERROR = 2
EXIT_INCONCLUSIVE = 3
EXIT_DORMANT = 4

VERDICT_EXIT = {
    "PASS": EXIT_PASS,
    "FAIL": EXIT_FAIL,
    "INCONCLUSIVE": EXIT_INCONCLUSIVE,
    "DORMANT_CODE": EXIT_DORMANT,
}
