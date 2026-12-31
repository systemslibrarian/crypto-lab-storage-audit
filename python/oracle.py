"""Public constructor."""

from labkit.game import PorGame


def create_game(exercise="sw-private", random_bytes=None):
    """Create one fresh game: you are a storage server that lost block 0."""
    return PorGame(exercise) if random_bytes is None else PorGame(exercise, random_bytes)


__all__ = ["create_game"]
