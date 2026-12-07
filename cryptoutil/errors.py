"""Custom exception used across the project.

Every *expected* problem (bad input, missing file, wrong hash format...) is
raised as a UtilityError. The command-line interface catches this one type
and prints a friendly message instead of an ugly Python traceback.
"""


class UtilityError(Exception):
    """A problem the user can understand and fix (not a bug in our code)."""
