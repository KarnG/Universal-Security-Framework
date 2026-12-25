"""What a person reads after a run: one page, and the same as JSON for other programs."""

from .change import compare
from .change import words as change_words
from .page import page
from .words import words

__all__ = ["change_words", "compare", "page", "words"]
