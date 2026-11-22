"""Synthetic sample Python file for NEXLOG File Search testing."""


def verify_connection(host: str, timeout: int = 5) -> bool:
    """Simulate a connection check."""
    if not host:
        raise ValueError("Host cannot be empty")
    return timeout > 0
