class ScamSpammerError(Exception):
    """Base class for errors raised by this package."""


class SafetyViolation(ScamSpammerError):
    """Raised when an operation would break one of the tool's safety guarantees."""


class AlreadyDetonated(SafetyViolation):
    """Raised when a sample has already had its one detonation."""
