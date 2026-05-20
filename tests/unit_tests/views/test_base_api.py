# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
"""Tests for superset.views.base_api module"""

import ast
from pathlib import Path

BASE_API_PATH = Path("superset/views/base_api.py")


def test_related_field_filter_init_has_return_annotation() -> None:
    source = BASE_API_PATH.read_text()
    tree = ast.parse(source)

    for node in ast.walk(tree):
        if not (isinstance(node, ast.ClassDef) and node.name == "RelatedFieldFilter"):
            continue
        for item in node.body:
            if not (isinstance(item, ast.FunctionDef) and item.name == "__init__"):
                continue
            assert item.returns is not None, "__init__ missing return type annotation"
            assert isinstance(item.returns, ast.Constant)
            assert item.returns.value is None
            return

    raise AssertionError("RelatedFieldFilter.__init__ not found")


def test_all_view_functions_have_return_annotations() -> None:
    views_dir = Path("superset/views")
    missing: list[str] = []

    for py_file in sorted(views_dir.rglob("*.py")):
        source = py_file.read_text()
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.returns is None:
                    missing.append(f"{py_file}:{node.lineno} {node.name}")

    assert not missing, "Functions missing return type annotations:\n" + "\n".join(
        f"  {m}" for m in missing
    )
