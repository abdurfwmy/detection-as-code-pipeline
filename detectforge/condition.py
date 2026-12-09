"""Parse and evaluate Sigma-style condition strings.

Grammar (lowest to highest precedence):
    expr   := term ("or" term)*
    term   := factor ("and" factor)*
    factor := "not" factor | "(" expr ")" | quantifier | NAME
    quantifier := ("1" | "all") "of" (NAME_WITH_WILDCARD | "them")
"""
import fnmatch
import re

TOKEN = re.compile(r"\(|\)|[^\s()]+")


class ConditionError(ValueError):
    pass


def tokenize(text):
    return TOKEN.findall(text)


class _Parser:
    def __init__(self, tokens, names):
        self.t, self.i, self.names = tokens, 0, names

    def peek(self):
        return self.t[self.i].lower() if self.i < len(self.t) else None

    def take(self):
        if self.i >= len(self.t):
            raise ConditionError("condition ended unexpectedly")
        tok = self.t[self.i]
        self.i += 1
        return tok

    def parse(self):
        node = self.expr()
        if self.i != len(self.t):
            raise ConditionError(f"unexpected '{self.t[self.i]}'")
        return node

    def expr(self):
        node = self.term()
        while self.peek() == "or":
            self.take()
            node = ("or", node, self.term())
        return node

    def term(self):
        node = self.factor()
        while self.peek() == "and":
            self.take()
            node = ("and", node, self.factor())
        return node

    def factor(self):
        tok = self.peek()
        if tok == "not":
            self.take()
            return ("not", self.factor())
        if tok == "(":
            self.take()
            node = self.expr()
            if self.peek() != ")":
                raise ConditionError("missing ')'")
            self.take()
            return node
        if tok in ("1", "all") and self.i + 1 < len(self.t) and self.t[self.i + 1].lower() == "of":
            self.take(); self.take()
            pattern = self.take()
            matched = (list(self.names) if pattern.lower() == "them"
                       else [n for n in self.names if fnmatch.fnmatch(n, pattern)])
            if not matched:
                raise ConditionError(f"'{pattern}' matches no selection")
            return ("any" if tok == "1" else "all", matched)
        name = self.take()
        if name not in self.names:
            raise ConditionError(f"unknown selection '{name}'")
        return ("name", name)


def parse(text, names):
    """Turn a condition string into a small tree. Raises ConditionError if invalid."""
    return _Parser(tokenize(text), set(names)).parse()


def evaluate(node, results):
    """results maps selection name -> bool."""
    kind = node[0]
    if kind == "name":
        return results[node[1]]
    if kind == "not":
        return not evaluate(node[1], results)
    if kind == "and":
        return evaluate(node[1], results) and evaluate(node[2], results)
    if kind == "or":
        return evaluate(node[1], results) or evaluate(node[2], results)
    if kind == "any":
        return any(results[n] for n in node[1])
    if kind == "all":
        return all(results[n] for n in node[1])
    raise ConditionError(f"bad node {kind}")
