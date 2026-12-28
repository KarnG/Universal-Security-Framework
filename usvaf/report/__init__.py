"""What a person reads after a run: one page, and the same as JSON for other programs. And what changed, for monitoring, and by standard."""

from .change import compare, last_of_each
from .change import words as change_words
from .feeds import events, metrics
from .page import page, standard_page
from .words import words

__all__ = ["change_words", "compare", "events", "last_of_each", "metrics", "page", "standard_page", "words"]
