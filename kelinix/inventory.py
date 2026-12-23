"""What is in the project: languages, manifests, imports. Facts only, no judgement."""
from __future__ import annotations

import ast
from collections import Counter
from pathlib import PurePosixPath

from .models import Snapshot
from .rules import parse_python

LANGUAGES = {".py": "Python", ".js": "JavaScript", ".ts": "TypeScript", ".java": "Java",
             ".go": "Go", ".rb": "Ruby", ".tf": "Terraform", ".sql": "SQL", ".sh": "Shell",
             ".yml": "YAML", ".yaml": "YAML", ".json": "JSON", ".html": "HTML", ".md": "Markdown"}
MANIFESTS = {"requirements.txt", "pyproject.toml", "setup.py", "Pipfile", "package.json",
             "pom.xml", "build.gradle", "go.mod", "Gemfile", "Dockerfile", "docker-compose.yml"}


def build_inventory(snap: Snapshot) -> dict:
    languages: Counter = Counter()
    manifests, workflows = [], []
    imports: Counter = Counter()
    for path, text in snap.files.items():
        pure = PurePosixPath(path)
        languages[LANGUAGES.get(pure.suffix.lower(), "Other")] += 1
        if pure.name in MANIFESTS:
            manifests.append(path)
        if path.startswith(".github/workflows/"):
            workflows.append(path)
        if pure.suffix == ".py":
            tree, _ = parse_python(text)
            if tree is None:
                continue
            seen = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    seen.update(a.name.split(".")[0] for a in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                    seen.add(node.module.split(".")[0])
            imports.update(seen)
    return {
        "files_read": len(snap.files),
        "files_or_folders_skipped": len(snap.skipped),
        "languages": dict(languages.most_common()),
        "manifests": sorted(manifests),
        "ci_workflows": sorted(workflows),
        "python_top_level_imports": dict(sorted(imports.items())),
    }
