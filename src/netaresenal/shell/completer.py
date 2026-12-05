"""prompt-toolkit completion wiring for the shell."""

from __future__ import annotations

from collections.abc import Callable, Iterable

from prompt_toolkit.completion import Completer, Completion
from prompt_toolkit.completion.base import CompleteEvent
from prompt_toolkit.document import Document

from .commands import completion_tree


def build_completer(tree: dict | None = None) -> Completer:
    """Return a completer for every command and its subcommands/keys."""

    from prompt_toolkit.completion import NestedCompleter

    return NestedCompleter.from_nested_dict(tree if tree is not None else completion_tree())


class ShellCompleter(Completer):
    """Completer that asks the shell for the current directory's tree.

    The main menu and every module directory expose different commands, so the
    suggestions are rebuilt lazily each time the user presses Tab.
    """

    def __init__(self, tree_provider: Callable[[], dict]) -> None:
        self._tree_provider = tree_provider

    def get_completions(
        self, document: Document, complete_event: CompleteEvent
    ) -> Iterable[Completion]:
        from prompt_toolkit.completion import NestedCompleter

        completer = NestedCompleter.from_nested_dict(self._tree_provider())
        yield from completer.get_completions(document, complete_event)
