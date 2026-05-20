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

from unittest.mock import MagicMock, patch

from superset import config as app_config


def test_talisman_enabled_defaults_to_true() -> None:
    assert app_config.TALISMAN_ENABLED is True


def test_talisman_config_has_csp() -> None:
    csp = app_config.TALISMAN_CONFIG.get("content_security_policy")
    assert csp is not None
    assert isinstance(csp, dict)


def test_talisman_csp_has_required_directives() -> None:
    csp = app_config.TALISMAN_CONFIG["content_security_policy"]
    required_directives = [
        "default-src",
        "script-src",
        "style-src",
        "img-src",
        "font-src",
        "connect-src",
        "object-src",
        "worker-src",
        "base-uri",
    ]
    for directive in required_directives:
        assert directive in csp, f"Missing CSP directive: {directive}"


def test_talisman_csp_default_src_is_self() -> None:
    csp = app_config.TALISMAN_CONFIG["content_security_policy"]
    assert "'self'" in csp["default-src"]


def test_talisman_csp_script_src_uses_strict_dynamic() -> None:
    csp = app_config.TALISMAN_CONFIG["content_security_policy"]
    assert "'self'" in csp["script-src"]
    assert "'strict-dynamic'" in csp["script-src"]


def test_talisman_csp_object_src_is_none() -> None:
    csp = app_config.TALISMAN_CONFIG["content_security_policy"]
    assert csp["object-src"] == "'none'"


def test_talisman_config_uses_nonce_for_scripts() -> None:
    assert "content_security_policy_nonce_in" in app_config.TALISMAN_CONFIG
    assert "script-src" in app_config.TALISMAN_CONFIG[
        "content_security_policy_nonce_in"
    ]


def test_talisman_dev_config_allows_unsafe_eval() -> None:
    dev_csp = app_config.TALISMAN_DEV_CONFIG["content_security_policy"]
    assert "'unsafe-eval'" in dev_csp["script-src"]


def test_talisman_enabled_env_var_override() -> None:
    with patch.dict("os.environ", {"TALISMAN_ENABLED": "false"}):
        result = app_config.utils.cast_to_boolean(
            __import__("os").environ.get("TALISMAN_ENABLED", True)
        )
        assert result is False


def test_init_app_applies_talisman_when_enabled() -> None:
    from superset.initialization import SupersetAppInitializer

    mock_app = MagicMock()
    mock_app.debug = False
    mock_app.config = {
        "TALISMAN_ENABLED": True,
        "TALISMAN_CONFIG": {"content_security_policy": {"default-src": ["'self'"]}},
        "TALISMAN_DEV_CONFIG": {},
        "DEBUG": False,
        "CONTENT_SECURITY_POLICY_WARNING": True,
        "ADDITIONAL_MIDDLEWARE": [],
    }

    initializer = SupersetAppInitializer(mock_app)

    with patch("superset.initialization.talisman") as mock_talisman, patch(
        "superset.initialization.Compress"
    ):
        initializer.configure_middlewares()

    mock_talisman.init_app.assert_called_once_with(
        mock_app,
        **mock_app.config["TALISMAN_CONFIG"],
    )


def test_init_app_skips_talisman_when_disabled() -> None:
    from superset.initialization import SupersetAppInitializer

    mock_app = MagicMock()
    mock_app.debug = False
    mock_app.config = {
        "TALISMAN_ENABLED": False,
        "TALISMAN_CONFIG": {"content_security_policy": {"default-src": ["'self'"]}},
        "TALISMAN_DEV_CONFIG": {},
        "DEBUG": False,
        "CONTENT_SECURITY_POLICY_WARNING": False,
        "ADDITIONAL_MIDDLEWARE": [],
    }

    initializer = SupersetAppInitializer(mock_app)

    with patch("superset.initialization.talisman") as mock_talisman, patch(
        "superset.initialization.Compress"
    ):
        initializer.configure_middlewares()

    mock_talisman.init_app.assert_not_called()


def test_init_app_uses_dev_config_in_debug_mode() -> None:
    from superset.initialization import SupersetAppInitializer

    mock_app = MagicMock()
    mock_app.debug = True
    dev_config: dict[str, object] = {
        "content_security_policy": {
            "default-src": ["'self'"],
            "script-src": ["'self'", "'unsafe-eval'"],
        }
    }
    mock_app.config = {
        "TALISMAN_ENABLED": True,
        "TALISMAN_CONFIG": {"content_security_policy": {"default-src": ["'self'"]}},
        "TALISMAN_DEV_CONFIG": dev_config,
        "DEBUG": False,
        "CONTENT_SECURITY_POLICY_WARNING": True,
        "ADDITIONAL_MIDDLEWARE": [],
    }

    initializer = SupersetAppInitializer(mock_app)

    with patch("superset.initialization.talisman") as mock_talisman, patch(
        "superset.initialization.Compress"
    ):
        initializer.configure_middlewares()

    mock_talisman.init_app.assert_called_once_with(
        mock_app,
        **dev_config,
    )
