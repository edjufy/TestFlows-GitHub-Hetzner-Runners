# Copyright 2023 Katteli Inc.
# TestFlows.com Open-Source Software Testing Framework (http://testflows.com)
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import os
import threading

from github import Auth

# GitHub App installation authentications shared by all callers
# so that installation access tokens are reused until PyGithub refreshes them
_app_auths: dict[tuple[int, int, str], Auth.AppInstallationAuth] = {}
_app_auths_lock = threading.Lock()


def uses_github_app(config) -> bool:
    """Return True if GitHub App authentication is configured."""
    return bool(
        config.github_app_id
        and config.github_app_installation_id
        and config.github_app_private_key
    )


def get_github_auth(config) -> Auth.Auth:
    """Return GitHub authentication for the configuration.

    If github_app_id, github_app_installation_id and github_app_private_key
    are set, returns GitHub App installation authentication (it takes precedence
    over github_token), otherwise returns token authentication using github_token.

    Use the returned object's token attribute to get the current access token
    for raw API requests. For GitHub App installation authentication,
    the object must first be passed to Github() so that it can request and
    refresh installation access tokens.
    """
    app_values = [
        config.github_app_id,
        config.github_app_installation_id,
        config.github_app_private_key,
    ]

    if not any(app_values):
        return Auth.Token(config.github_token)

    if not all(app_values):
        raise ValueError(
            "GitHub App authentication requires github_app_id, "
            "github_app_installation_id and github_app_private_key"
        )

    key = (
        int(config.github_app_id),
        int(config.github_app_installation_id),
        os.path.abspath(os.path.expanduser(config.github_app_private_key)),
    )

    with _app_auths_lock:
        auth = _app_auths.get(key)
        if auth is None:
            app_id, installation_id, private_key_path = key
            with open(private_key_path, "r", encoding="utf-8") as private_key_file:
                private_key = private_key_file.read()
            auth = Auth.AppAuth(app_id, private_key).get_installation_auth(
                installation_id
            )
            _app_auths[key] = auth

    return auth
