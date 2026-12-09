#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
test_magpie_cli
----------------------------------

Tests for :mod:`magpie.cli` module.
"""
import contextlib
import json
import os
import subprocess
import tempfile
from typing import TYPE_CHECKING
from urllib.parse import urlparse

import mock
import requests
import six

from magpie.cli import batch_update_permissions, batch_update_users, magpie_helper_cli, purge_expired_network_tokens
from magpie.constants import get_constant
from magpie.permissions import Permission, PermissionType
from magpie.services import ServiceAPI, ServiceWPS
from tests import runner, utils

if six.PY2:
    from backports import tempfile as tempfile2  # noqa  # pylint: disable=E0611,no-name-in-module  # Python 2
else:
    tempfile2 = tempfile  # pylint: disable=C0103,invalid-name
if TYPE_CHECKING:
    from magpie.typedefs import JSON

KNOWN_HELPERS = [
    "batch_update_users",
    "batch_update_permissions",
    "register_defaults",
    "register_providers",
    "run_db_migration",
    "send_email",
    "sync_resources",
    "purge_expired_network_tokens"
]


def run_and_get_output(command, trim=True, expect_output=True):
    cmd = " ".join(command) if isinstance(command, (list, tuple)) else command
    env = {"PATH": os.path.expandvars(os.environ["PATH"])}  # when debugging, explicit expand of install path required
    pipe = subprocess.PIPE
    with subprocess.Popen(cmd, shell=True, env=env, universal_newlines=True, stdout=pipe) as proc:  # nosec # noqa
        out, err = proc.communicate()
    assert not err, "process returned with error code {}".format(err)
    # when no output is present, it is either because CLI was not installed correctly, or caused by some other error
    out_lines = [line for line in out.splitlines() if not trim or (line and not line.startswith(" "))]
    if expect_output:
        assert out != "", "process did not execute as expected, no output available"
        assert len(out_lines), "could not retrieve any console output"
    return out_lines


def magpie_cli_helper_alias(alias):
    out_lines = run_and_get_output(alias + " --help", trim=False)
    assert "usage: " + alias in out_lines[0]
    assert all([helper in out_lines[1] for helper in KNOWN_HELPERS])


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_cli_help():
    magpie_cli_helper_alias("magpie_cli")


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_helper_help():
    magpie_cli_helper_alias("magpie_helper")


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_helper_as_python():
    for helper in KNOWN_HELPERS:
        args = [helper, "--help"]
        try:
            magpie_helper_cli(args)
        except SystemExit as exc:
            assert exc.code == 0, "success output expected, non-zero or not None are errors"
        except Exception as exc:
            raise AssertionError("unexpected error raised instead of success exit code: [{!s}]".format(exc))
        else:
            raise AssertionError("expected exit code on help call not raised")


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_batch_update_permissions_help_via_magpie_helper():
    out_lines = run_and_get_output("magpie_helper batch_update_permissions --help")
    assert "usage: magpie_helper batch_update_permissions" in out_lines[0]
    assert "Magpie helper to create or delete a set of permissions." in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_batch_update_permissions_help_directly():
    out_lines = run_and_get_output("magpie_batch_update_permissions --help")
    assert "usage: magpie_batch_update_permissions" in out_lines[0]
    assert "Magpie helper to create or delete a set of permissions." in out_lines[1]


def _test_magpie_batch_update_permissions_command(api_or_db):
    test_admin_usr = get_constant("MAGPIE_TEST_ADMIN_USERNAME", raise_not_set=False, raise_missing=False)
    test_admin_pwd = get_constant("MAGPIE_TEST_ADMIN_PASSWORD", raise_not_set=False, raise_missing=False)
    if not test_admin_usr or not test_admin_pwd:
        test_admin_usr = get_constant("MAGPIE_ADMIN_USER")
        test_admin_pwd = get_constant("MAGPIE_ADMIN_PASSWORD")

    test_grp = "unittest-batch-update-perms-cmd-group"
    test_usr = "unittest-batch-update-perms-cmd-user"
    test_api = "unittest-batch-update-perms-cmd-api"
    test_wps = "unittest-batch-update-perms-cmd-wps"
    test_url = "http://localhost"
    test_app = utils.get_test_magpie_app()

    if api_or_db == "api":
        test_args = [
            "api",
            "-u", test_url,
            "-U", test_admin_usr,
            "-P", test_admin_pwd,
        ]
    else:
        test_args = ["db"]

    def mock_request(method, url, *args, **kwargs):
        _path = urlparse(url).path
        # because CLI utility does multiple login tests, we must force TestApp logout to forget session
        # otherwise, error is raised because of user session mismatch between previous login and new one requested
        if _path.startswith("/signin"):
            utils.check_or_try_logout_user(test_app)
        return utils.test_request(test_app, method, _path, *args, **kwargs)

    _, test_admin_cookies = utils.check_or_try_login_user(test_app, username=test_admin_usr, password=test_admin_pwd)

    # cleanup in case of previous run
    utils.TestSetup.delete_TestUser(test_app, override_user_name=test_usr, override_cookies=test_admin_cookies)
    utils.TestSetup.delete_TestGroup(test_app, override_group_name=test_grp, override_cookies=test_admin_cookies)
    utils.TestSetup.delete_TestService(test_app, override_service_name=test_api, override_cookies=test_admin_cookies)
    utils.TestSetup.delete_TestService(test_app, override_service_name=test_wps, override_cookies=test_admin_cookies)

    utils.TestSetup.create_TestService(test_app,
                                       override_service_name=test_api,
                                       override_service_type=ServiceAPI.service_type)
    utils.TestSetup.create_TestService(test_app,
                                       override_service_name=test_wps,
                                       override_service_type=ServiceWPS.service_type)

    def run_command(__operation_name, operation_args):
        with mock.patch("requests.Session.request", side_effect=mock_request):
            with mock.patch("requests.request", side_effect=mock_request):
                err_code = batch_update_permissions.main(operation_args)
                assert err_code == 0, "failed execution due to invalid arguments"

    with contextlib.ExitStack() as stack:
        tmp_file = stack.enter_context(tempfile.NamedTemporaryFile(mode="w", suffix=".json"))
        perms1 = {
            "permissions": [
                {
                    "group": test_grp,
                    "service": test_api,
                    "resource": "/v1",
                    "permission": Permission.READ.value,
                    "action": "create",
                }
            ]
        }
        tmp_file.write(json.dumps(perms1))
        tmp_file.flush()
        tmp_file.seek(0)
        test_args += ["-c", tmp_file.name]

        tmp_file = stack.enter_context(tempfile.NamedTemporaryFile(mode="w", suffix=".json"))
        perms2 = {
            "permissions": [
                {
                    "user": test_usr,
                    "service": test_wps,
                    "permission": Permission.GET_CAPABILITIES.value,
                    "action": "create",
                }
            ]
        }
        tmp_file.write(json.dumps(perms2))
        tmp_file.flush()
        tmp_file.seek(0)
        test_args += ["-c", tmp_file.name]

        test_args += ["--verbose"]
        run_command("batch_update_permissions", test_args)

    path = f"/groups/{test_grp}/resources"
    resp = utils.test_request(test_app, "GET", path)
    body = utils.check_response_basic_info(resp)
    res_api = body["resources"][ServiceAPI.service_type][test_api]  # type: JSON
    res_wps = body["resources"][ServiceWPS.service_type][test_wps]  # type: JSON
    perms_res_api = res_api["permissions"]
    perms_res_wps = res_wps["permissions"]
    utils.check_val_equal(len(perms_res_wps), 0)
    utils.check_val_equal(len(perms_res_api), 0, msg="Permission should not be created directly on the service.")
    res_res_api = res_api["resources"]
    utils.check_val_equal(len(res_res_api), 1, msg="Resource should have been created dynamically.")
    perms_sub_api = res_res_api[list(res_res_api)[0]]["permissions"]  # type: JSON
    utils.check_val_equal(len(perms_sub_api), 1)
    utils.check_val_equal(perms_sub_api[0]["name"], Permission.READ.value)
    utils.check_val_equal(perms_sub_api[0]["type"], PermissionType.INHERITED.value)

    path = f"/users/{test_usr}/resources"
    resp = utils.test_request(test_app, "GET", path)
    body = utils.check_response_basic_info(resp)
    res_api = body["resources"][ServiceAPI.service_type][test_api]
    res_wps = body["resources"][ServiceWPS.service_type][test_wps]
    perms_res_api = res_api["permissions"]
    perms_res_wps = res_wps["permissions"]
    utils.check_val_equal(len(perms_res_api), 0)
    utils.check_val_equal(len(perms_res_wps), 1)
    utils.check_val_equal(perms_res_wps[0]["name"], Permission.GET_CAPABILITIES.value)
    utils.check_val_equal(perms_res_wps[0]["type"], PermissionType.DIRECT.value)


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_batch_update_permissions_command_api():
    _test_magpie_batch_update_permissions_command("api")


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_batch_update_permissions_command_db():
    _test_magpie_batch_update_permissions_command("db")


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_batch_update_users_help_via_magpie_helper():
    out_lines = run_and_get_output("magpie_helper batch_update_users --help")
    assert "usage: magpie_helper batch_update_users" in out_lines[0]
    assert "Batch update users on a running Magpie instance" in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_batch_update_users_help_directly():
    out_lines = run_and_get_output("magpie_batch_update_users --help")
    assert "usage: magpie_batch_update_users" in out_lines[0]
    assert "Batch update users on a running Magpie instance" in out_lines[1]


def run_batch_update_user_command(test_app, expected_users, create_command_xargs, delete_command_xargs):
    """
    Tests batch user creation and deletion of the CLI utility.

    Because CLI utility employs requests that cannot be mocked if executed through sub-process, we call it directly.
    """
    test_admin_usr = get_constant("MAGPIE_TEST_ADMIN_USERNAME", raise_not_set=False, raise_missing=False)
    test_admin_pwd = get_constant("MAGPIE_TEST_ADMIN_PASSWORD", raise_not_set=False, raise_missing=False)
    if not test_admin_usr or not test_admin_pwd:
        test_admin_usr = get_constant("MAGPIE_ADMIN_USER")
        test_admin_pwd = get_constant("MAGPIE_ADMIN_PASSWORD")
    test_url = "http://localhost"

    def mock_request(*args, **kwargs):
        method, url, args = args[0], args[1], args[2:]
        path = url.replace(test_url, "")
        # because CLI utility does multiple login tests, we must force TestApp logout to forget session
        # otherwise, error is raised because of user session mismatch between previous login and new one requested
        if path.startswith("/signin"):
            utils.check_or_try_logout_user(test_app)
        return utils.test_request(test_app, method, path, *args, **kwargs)

    def run_command(operation_name, operation_args):
        with tempfile2.TemporaryDirectory() as tmpdir:
            with mock.patch("requests.Session.request", side_effect=mock_request):
                with mock.patch("requests.request", side_effect=mock_request):
                    cmd = [test_url, test_admin_usr, test_admin_pwd, "-o", tmpdir] + operation_args
                    assert batch_update_users.main(cmd) == 0, "failed execution due to invalid arguments"
                    assert len(os.listdir(tmpdir)) == 1, "utility should have produced 1 output file"
                    file = os.path.join(tmpdir, os.listdir(tmpdir)[0])
                    utils.check_val_is_in(operation_name, file)
                    assert os.path.isfile(file)
                    with open(file, mode="r", encoding="utf-8") as fd:
                        file_text = fd.read()
                    assert all([test_user in file_text for test_user in expected_users]), \
                        "all users should have been processed and logged in output result file"

    # cleanup in case of previous failure
    _, test_admin_cookies = utils.check_or_try_login_user(test_app, username=test_admin_usr, password=test_admin_pwd)
    for user in expected_users:
        utils.TestSetup.delete_TestUser(test_app, override_user_name=user,  # noqa
                                        override_headers={}, override_cookies=test_admin_cookies)
    utils.check_or_try_logout_user(test_app)

    # test user creation and validate that users were all created
    run_command("create", create_command_xargs)
    utils.check_or_try_logout_user(test_app)
    _, test_admin_cookies = utils.check_or_try_login_user(test_app, username=test_admin_usr, password=test_admin_pwd)
    resp = utils.test_request(test_app, "GET", "/users", cookies=test_admin_cookies)
    body = utils.check_response_basic_info(resp)
    for user in expected_users:
        utils.check_val_is_in(user, body["user_names"])

    # test user deletion and validate users are all deleted
    run_command("delete", ["-D"] + delete_command_xargs)
    utils.check_or_try_logout_user(test_app)
    _, test_admin_cookies = utils.check_or_try_login_user(test_app, username=test_admin_usr, password=test_admin_pwd)
    resp = utils.test_request(test_app, "GET", "/users", cookies=test_admin_cookies)
    body = utils.check_response_basic_info(resp)
    for user in expected_users:
        utils.check_val_not_in(user, body["user_names"])


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
@runner.MAGPIE_TEST_FUNCTIONAL
def test_magpie_batch_update_users_validate_operations_from_args():
    test_users = ["unittest-batch-register-user-args-{}".format(i) for i in range(1, 4)]
    test_app = utils.get_test_magpie_app()
    test_args_create = ["-u"] + test_users + ["-e"] + ["{}@email.com".format(user) for user in test_users]
    test_args_delete = ["-u"] + test_users
    run_batch_update_user_command(test_app, test_users, test_args_create, test_args_delete)


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
@runner.MAGPIE_TEST_FUNCTIONAL
def test_magpie_batch_update_users_validate_operations_from_file():
    test_users = ["unittest-batch-register-user-file-{}".format(i) for i in range(1, 4)]
    test_app = utils.get_test_magpie_app()
    user_config = {
        "users": [{"username": user, "email": "{}@email.com".format(user)} for user in test_users]
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as tmp_file:
        tmp_file.write(json.dumps(user_config))
        tmp_file.seek(0)
        test_args = ["-f", tmp_file.name]
        run_batch_update_user_command(test_app, test_users, test_args, test_args)


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_register_defaults_help_via_magpie_helper():
    out_lines = run_and_get_output("magpie_helper register_defaults --help")
    assert "usage: magpie_helper register_defaults" in out_lines[0]
    assert "Registers default users and groups in Magpie" in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_register_defaults_help_directly():
    out_lines = run_and_get_output("magpie_register_defaults --help")
    assert "usage: magpie_register_defaults" in out_lines[0]
    assert "Registers default users and groups in Magpie" in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_register_providers_help_via_magpie_helper():
    out_lines = run_and_get_output("magpie_helper register_providers --help")
    assert "usage: magpie_helper register_providers" in out_lines[0]
    assert "Register service providers into Magpie" in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_register_providers_help_directly():
    out_lines = run_and_get_output("magpie_register_providers --help")
    assert "usage: magpie_register_providers" in out_lines[0]
    assert "Register service providers into Magpie" in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_run_db_migration_help_via_magpie_helper():
    out_lines = run_and_get_output("magpie_helper run_db_migration --help")
    assert "usage: magpie_helper run_db_migration" in out_lines[0]
    assert "Run Magpie database migration." in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_run_db_migration_help_directly():
    out_lines = run_and_get_output("magpie_run_db_migration --help")
    assert "usage: magpie_run_db_migration" in out_lines[0]
    assert "Run Magpie database migration." in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_send_email_help_via_magpie_helper():
    out_lines = run_and_get_output("magpie_helper send_email --help")
    assert "usage: magpie_helper send_email" in out_lines[0]
    assert "Sends email notification using SMTP connection" in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_send_email_help_directly():
    out_lines = run_and_get_output("magpie_send_email --help")
    assert "usage: magpie_send_email" in out_lines[0]
    assert "Sends email notification using SMTP connection" in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_sync_resources_help_via_magpie_helper():
    out_lines = run_and_get_output("magpie_helper sync_resources --help")
    assert "usage: magpie_helper sync_resources" in out_lines[0]
    assert "Synchronize local and remote resources based on Magpie Service sync-type" in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
def test_magpie_sync_resources_help_directly():
    out_lines = run_and_get_output("magpie_sync_resources --help")
    assert "usage: magpie_sync_resources" in out_lines[0]
    assert "Synchronize local and remote resources based on Magpie Service sync-type" in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
@runner.MAGPIE_TEST_NETWORK
def test_purge_expired_network_tokens_help_via_magpie_helper():
    out_lines = run_and_get_output("magpie_helper purge_expired_network_tokens --help")
    assert "usage: magpie_helper purge_expired_network_tokens" in out_lines[0]
    assert "Delete all expired network tokens." in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
@runner.MAGPIE_TEST_NETWORK
def test_purge_expired_network_tokens_help_directly():
    out_lines = run_and_get_output("magpie_purge_expired_network_tokens --help")
    assert "usage: magpie_purge_expired_network_tokens" in out_lines[0]
    assert "Delete all expired network tokens." in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
@runner.MAGPIE_TEST_NETWORK
def test_purge_expired_network_tokens():
    test_url = "http://localhost"
    test_username = "test_username"
    test_password = "qwertyqwerty"

    def mocked_request(*args, **_kwargs):
        method, *_ = args
        response = requests.Response()
        response.status_code = 200
        if method == "DELETE":
            response._content = '{"deleted": 101}'.encode()  # pylint: disable=C4001,W0212
        return response

    with mock.patch("requests.Session.request", side_effect=mocked_request) as session_mock:
        cmd = ["api", test_url, test_username, test_password]
        assert purge_expired_network_tokens.main(cmd) == 0, "failed execution due to invalid arguments"
        session_mock.assert_any_call("POST", "{}/signin".format(test_url), data=None,
                                     json={"user_name": "test_username", "password": "qwertyqwerty"})
        session_mock.assert_any_call("DELETE", "{}/network/tokens?expired_only=true".format(test_url))


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
@runner.MAGPIE_TEST_NETWORK
def test_create_private_key_help_via_magpie_helper():
    out_lines = run_and_get_output("magpie_helper create_private_key --help")
    assert "usage: magpie_helper create_private_key" in out_lines[0]
    assert "Create a private key used to generate a JSON Web Key." in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
@runner.MAGPIE_TEST_NETWORK
def test_create_private_key_help_directly():
    out_lines = run_and_get_output("magpie_create_private_key --help")
    assert "usage: magpie_create_private_key" in out_lines[0]
    assert "Create a private key used to generate a JSON Web Key." in out_lines[1]


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
@runner.MAGPIE_TEST_NETWORK
def test_create_private_key_create_file():
    tmp_file = tempfile.NamedTemporaryFile(mode="w")  # pylint: disable=R1732
    tmp_file.close()
    try:
        run_and_get_output("magpie_create_private_key --key-file {}".format(tmp_file.name), expect_output=False)
        with open(tmp_file.name, encoding="utf-8") as f:
            key_content = f.read()
            assert "PRIVATE KEY" in key_content.splitlines()[0]
            assert "ENCRYPTED" not in key_content
    finally:
        os.unlink(tmp_file.name)


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
@runner.MAGPIE_TEST_NETWORK
def test_create_private_key_create_file_no_force_exists():
    tmp_file = tempfile.NamedTemporaryFile(mode="w", delete=False)  # pylint: disable=R1732
    tmp_file.close()
    try:
        out = run_and_get_output("magpie_create_private_key --key-file {}".format(tmp_file.name), expect_output=False)
        assert "File {} already exists.".format(tmp_file.name) in out[0]
    finally:
        os.unlink(tmp_file.name)


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
@runner.MAGPIE_TEST_NETWORK
def test_create_private_key_create_file_force_exists():
    tmp_file = tempfile.NamedTemporaryFile(mode="w")  # pylint: disable=R1732
    tmp_file.close()
    try:
        run_and_get_output("magpie_create_private_key --force --key-file {}".format(tmp_file.name), expect_output=False)
        with open(tmp_file.name, encoding="utf-8") as f:
            key_content = f.read()
            assert "PRIVATE KEY" in key_content.splitlines()[0]
            assert "ENCRYPTED" not in key_content

    finally:
        os.unlink(tmp_file.name)


@runner.MAGPIE_TEST_CLI
@runner.MAGPIE_TEST_LOCAL
@runner.MAGPIE_TEST_NETWORK
def test_create_private_key_create_file_with_password():
    tmp_file = tempfile.NamedTemporaryFile(mode="w")  # pylint: disable=R1732
    tmp_file.close()
    try:
        run_and_get_output("magpie_create_private_key --password qwertqwerty --key-file {}".format(tmp_file.name),
                           expect_output=False)
        with open(tmp_file.name, encoding="utf-8") as f:
            key_content = f.read()
            assert "PRIVATE KEY" in key_content.splitlines()[0]
            assert "ENCRYPTED" in key_content
    finally:
        os.unlink(tmp_file.name)
