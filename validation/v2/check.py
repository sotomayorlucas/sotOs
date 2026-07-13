#!/usr/bin/env python3
"""Independent exact checker for the SOT V2 finite stochastic kernel.

The checker uses only Python's standard library and Fraction arithmetic.  It does
not import or execute the Lean implementation.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction as F
from itertools import product
import hashlib
import json
import random
from pathlib import Path
from typing import Iterable, List, Sequence


Matrix = List[List[F]]


def tv(p: Sequence[F], q: Sequence[F]) -> F:
    assert len(p) == len(q)
    return sum(abs(a - b) for a, b in zip(p, q)) / 2


def compose(e: Matrix, d: Matrix) -> Matrix:
    return [
        [sum(e[x][a] * d[a][b] for a in range(len(d))) for b in range(len(d[0]))]
        for x in range(len(e))
    ]


def joint_error(r: Matrix, q: Matrix, u: Matrix, x: int) -> F:
    return sum(
        abs(r[x][z] * q[x][w] - r[x][z] * u[z][w])
        for z in range(len(r[0]))
        for w in range(len(q[0]))
    ) / 2


def marginal_error(r: Matrix, q: Matrix, u: Matrix, x: int) -> F:
    return tv(q[x], compose(r, u)[x])


def conditional_radius(r: Matrix, q: Matrix, u: Matrix, x: int) -> F:
    vals = [tv(q[x], u[z]) for z, p in enumerate(r[x]) if p > 0]
    return max(vals, default=F(0))


def overlap_constancy(r: Matrix, q: Matrix) -> bool:
    for z in range(len(r[0])):
        active = [x for x in range(len(r)) if r[x][z] > 0]
        if any(q[x] != q[active[0]] for x in active[1:]):
            return False
    return True


def canonical_overlap_updater(r: Matrix, q: Matrix) -> Matrix:
    out: Matrix = []
    for z in range(len(r[0])):
        active = [x for x in range(len(r)) if r[x][z] > 0]
        out.append(q[active[0]] if active else q[0])
    return out


def causal_exact(r: Matrix, q: Matrix, u: Matrix) -> bool:
    for x in range(len(r)):
        for z in range(len(r[0])):
            for w in range(len(q[0])):
                if r[x][z] * q[x][w] != r[x][z] * u[z][w]:
                    return False
    return True


def causal_budget(values: Sequence[F]) -> F:
    e = F(0)
    for a in reversed(values):
        e = a + (1 - a) * e
    return e


def product_bound(values: Sequence[F]) -> F:
    p = F(1)
    for a in values:
        p *= 1 - a
    return 1 - p


def dot(a: Sequence[F], b: Sequence[F]) -> F:
    return sum(x * y for x, y in zip(a, b))


def mat_vec(a: Matrix, x: Sequence[F]) -> List[F]:
    return [dot(row, x) for row in a]


def transpose_mul(y: Sequence[F], a: Matrix) -> List[F]:
    return [sum(y[i] * a[i][j] for i in range(len(a))) for j in range(len(a[0]))]


def weak_duality_holds(a: Matrix, b: Sequence[F], c: Sequence[F], x: Sequence[F], y: Sequence[F]) -> bool:
    primal = all(v >= 0 for v in x) and all(lhs >= rhs for lhs, rhs in zip(mat_vec(a, x), b))
    dual = all(v >= 0 for v in y) and all(lhs <= rhs for lhs, rhs in zip(transpose_mul(y, a), c))
    return primal and dual and dot(b, y) <= dot(c, x)


def random_distribution(rng: random.Random, n: int) -> List[F]:
    weights = [rng.randint(1, 9) for _ in range(n)]
    total = sum(weights)
    return [F(w, total) for w in weights]


def audit_overlap_theorem(rng: random.Random, trials: int = 300) -> int:
    checked = 0
    for _ in range(trials):
        nx, nz, nw = 4, 3, 3
        # Build an R with random support and ensure every row is a distribution.
        r = []
        for _x in range(nx):
            raw = [rng.randint(0, 5) for _ in range(nz)]
            if sum(raw) == 0:
                raw[rng.randrange(nz)] = 1
            total = sum(raw)
            r.append([F(v, total) for v in raw])

        # Construct Q constant on every connected component of the overlap graph.
        parent = list(range(nx))

        def find(i: int) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        def union(i: int, j: int) -> None:
            a, b = find(i), find(j)
            if a != b:
                parent[b] = a

        for z in range(nz):
            active = [x for x in range(nx) if r[x][z] > 0]
            for x in active[1:]:
                union(active[0], x)

        rows = {}
        q = []
        for x in range(nx):
            root = find(x)
            rows.setdefault(root, random_distribution(rng, nw))
            q.append(rows[root])

        assert overlap_constancy(r, q)
        u = canonical_overlap_updater(r, q)
        assert causal_exact(r, q, u)
        checked += 1
    return checked


def audit_error_hierarchy(rng: random.Random, trials: int = 500) -> int:
    checked = 0
    for _ in range(trials):
        nx, nz, nw = 3, 3, 3
        r = [random_distribution(rng, nz) for _ in range(nx)]
        q = [random_distribution(rng, nw) for _ in range(nx)]
        u = [random_distribution(rng, nw) for _ in range(nz)]
        for x in range(nx):
            m = marginal_error(r, q, u, x)
            j = joint_error(r, q, u, x)
            a = conditional_radius(r, q, u, x)
            assert m <= j <= a
            checked += 1
    return checked


def audit_weak_duality(rng: random.Random, trials: int = 300) -> int:
    checked = 0
    for _ in range(trials):
        ni, nj = 4, 5
        a = [[F(rng.randint(0, 5)) for _ in range(nj)] for _ in range(ni)]
        x = [F(rng.randint(0, 5)) for _ in range(nj)]
        y = [F(rng.randint(0, 5)) for _ in range(ni)]
        ax = mat_vec(a, x)
        aty = transpose_mul(y, a)
        # Make b and c feasible by construction.
        b = [v - F(rng.randint(0, 3)) for v in ax]
        c = [v + F(rng.randint(0, 3)) for v in aty]
        assert weak_duality_holds(a, b, c, x, y)
        checked += 1
    return checked


def main() -> None:
    noisy = [[F(3, 4), F(1, 4)], [F(1, 4), F(3, 4)]]
    identity = [[F(1), F(0)], [F(0), F(1)]]
    fair = [[F(1, 2), F(1, 2)], [F(1, 2), F(1, 2)]]

    canonical = {
        "marginal_identity": str(marginal_error(noisy, noisy, identity, 0)),
        "joint_identity": str(joint_error(noisy, noisy, identity, 0)),
        "uniform_conditional": str(tv(noisy[0], fair[0])),
        "overlap_constancy": overlap_constancy(noisy, noisy),
        "causal_exact_identity": causal_exact(noisy, noisy, identity),
    }
    assert canonical == {
        "marginal_identity": "0",
        "joint_identity": "3/8",
        "uniform_conditional": "1/4",
        "overlap_constancy": False,
        "causal_exact_identity": False,
    }

    rng = random.Random(20260713)
    results = {
        "canonical": canonical,
        "overlap_audits": audit_overlap_theorem(rng),
        "hierarchy_checks": audit_error_hierarchy(rng),
        "weak_duality_audits": audit_weak_duality(rng),
        "budget_checks": 0,
    }

    for _ in range(1000):
        values = [F(rng.randint(0, 10), 10) for _ in range(rng.randint(0, 8))]
        assert causal_budget(values) == product_bound(values)
        results["budget_checks"] += 1

    encoded = json.dumps(results, sort_keys=True, indent=2).encode()
    results["sha256_without_digest"] = hashlib.sha256(encoded).hexdigest()

    out = Path("validation/v2/results.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
