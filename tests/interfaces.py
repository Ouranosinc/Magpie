import datetime
import html
import itertools
import json
import os
import secrets
import string
import unittest
import uuid
from abc import ABCMeta, abstractmethod
from copy import deepcopy
from typing import TYPE_CHECKING

import jwt
import pyramid.testing
import pytest
import six
import yaml
from pyramid.interfaces import IRequestExtensions
from six.moves.urllib.parse import parse_qs, urlparse
from webtest.app import TestApp

from magpie import __meta__
from magpie.adapter import MagpieAdapter
from magpie.api import schemas as s
from magpie.api.webhooks import webhook_update_error_status
from magpie.constants import MAGPIE_ROOT, get_constant
from magpie.models import RESOURCE_TYPE_DICT, Directory, File, Layer, Process, Route, Service, UserStatuses, Workspace
from magpie.permissions import (
    PERMISSION_REASON_DEFAULT,
    PERMISSION_REASON_MULTIPLE,
    Access,
    Permission,
    PermissionSet,
    PermissionType,
    Scope
)
from magpie.register import pseudo_random_string
from magpie.services import (
    SERVICE_TYPE_DICT,
    ServiceAccess,
    ServiceAPI,
    ServiceGeoserver,
    ServiceJupyter,
    ServiceNCWMS2,
    ServiceTHREDDS
)
from magpie.utils import (
    CONTENT_TYPE_FORM,
    CONTENT_TYPE_HTML,
    CONTENT_TYPE_JSON,
    CONTENT_TYPE_PLAIN,
    CONTENT_TYPE_TXT_XML
)
from tests import runner, utils
from tests.utils import TestVersion, check_network_mode

if TYPE_CHECKING:
    # pylint: disable=W0611,unused-import
    from typing import Dict, List, Optional, Set, Tuple, Union

    from pytest_httpserver import HTTPServer
    from sqlalchemy.orm.session import Session

    from magpie.typedefs import JSON, CookiesType, HeadersType, PermissionDict, SettingsType, Str


@six.add_metaclass(ABCMeta)
class ConfigTestCase(object):
    """
    Various test configuration fields that can be employed across test case implementations.
    """
    # pylint: disable=C0103,invalid-name

    # note: all following should be overridden by Test Case accordingly to the needs of their unit tests
    version = None                          # type: Optional[Str]
    require = None                          # type: Optional[Str]
    url = None                              # type: Optional[Str]
    app = None                              # type: Optional[TestApp]
    # parameters for setup operations, admin-level access to the app
    grp = None                              # type: Optional[Str]
    usr = None                              # type: Optional[Str]
    pwd = None                              # type: Optional[Str]
    cookies = None                          # type: Optional[CookiesType]
    headers = None                          # type: Optional[HeadersType]
    json_headers = {"Accept": CONTENT_TYPE_JSON, "Content-Type": CONTENT_TYPE_JSON}
    # parameters for testing, extracted automatically within 'utils.TestSetup' methods
    # test cookies/headers can match above admin cookies/headers for test suites targeting administrative operations
    # for other access level operations, they should correspond to another appropriate test user
    test_headers = None                     # type: Optional[HeadersType]
    test_cookies = None                     # type: Optional[CookiesType]
    test_service_type = None                # type: Optional[Str]
    test_service_name = None                # type: Optional[Str]
    test_services_info = None               # type: Optional[Dict[Str, JSON]]
    test_service_resource_perms = None      # type: Optional[List[Permission]]
    test_resource_name = None               # type: Optional[Str]
    test_resource_type = None               # type: Optional[Str]
    test_resource_class = None              # type: Optional[Str]
    test_resource_perm_name = None          # type: Optional[Str]
    test_resource_perm_type = None          # type: Optional[Permission]
    test_admin = None                       # type: Optional[Str]
    test_user_name = None                   # type: Optional[Str]  # also used as password when creating test user
    test_group_name = None                  # type: Optional[Str]
    test_node_host = None                   # type: Optional[Str]
    test_node_port = None                   # type: Optional[int]
    test_node_name = None                   # type: Optional[Str]
    test_node_base_url = None               # type: Optional[Str]
    test_node_jwks_url = None               # type: Optional[Str]
    test_node_token_url = None              # type: Optional[Str]
    test_authorization_url = None           # type: Optional[Str]
    test_redirect_uris = None               # type: Optional[JSON]
    test_remote_user_name = None            # type: Optional[Str]

    # extra parameters to indicate cleanup on final tear down
    # add new test values on test case startup before they *potentially* get interrupted because of error
    reserved_users = None                   # type: Optional[List[Str]]
    reserved_groups = None                  # type: Optional[List[Str]]
    extra_user_names = set()                # type: Set[Str]
    extra_group_names = set()               # type: Set[Str]
    extra_resource_ids = set()              # type: Set[int]
    extra_service_names = set()             # type: Set[Str]
    extra_node_names = set()                # type: Set[Str]
    extra_remote_user_names = set()         # type: Set[Tuple[Str, Str]]
    extra_network_tokens = set()            # type: Set[Tuple[Str, Str]]
    extra_remote_servers = {}               # type: Dict[Tuple[Str, int], HTTPServer]


@six.add_metaclass(ABCMeta)
class BaseTestCase(ConfigTestCase, unittest.TestCase):
    """
    Base definition for all other `Test Case` interfaces.

    The implementers must provide :meth:`setUpClass` which prepares the various test parameters, session cookies and
    the local application or remote Magpie URL configuration to evaluate test cases on.

    The implementing `Test Case` must also set :attr:`__test__` to ``True`` so that tests are picked up as executable.

    .. note::
        Attribute attr:`__test__` is employed to avoid duplicate runs of this base class or other derived classes that
        must not be considered as the *final implementer* `Test Case`.
    """
    # pylint: disable=C0103,invalid-name

    # NOTE: don't forget to override this, or your specialized test-suite will not run
    __test__ = False    # won't run this as a test case, only its derived classes that overrides to True

    @classmethod
    @abstractmethod
    def setUpClass(cls):
        raise NotImplementedError

    @classmethod
    def tearDownClass(cls):
        """
        Run cleanup and tear down any testing references to the application.
        """
        # reset app, just in case some test messed with it that would break cleanup
        cls.usr = get_constant("MAGPIE_ADMIN_USER")
        cls.pwd = get_constant("MAGPIE_ADMIN_PASSWORD")
        cls.app = cls.app or cls.url or utils.get_test_magpie_app(settings=getattr(cls, "settings", None))
        cls.cleanup()
        pyramid.testing.tearDown()

    @classmethod
    def cleanup(cls):
        """
        Cleans up any left-over known object prefixed by ``test_`` as well as any other items added to sets prefixed by
        ``extra_``, in case tests did not do manual cleanup (e.g.: because it raised midway or was simply omitted).

        .. note::
            This cleanup procedure assumes that all ``TestSetup.create_<TestItem>`` operations add
            their respective ``<TestItem>`` instance to the corresponding ``TestCase.extra_<test_items>`` sets.
        """
        # avoid removal of reserved keyword user/group, since it will fail with magpie '>=2.x'
        cls.reserved_users = [get_constant("MAGPIE_ADMIN_USER"), get_constant("MAGPIE_ANONYMOUS_USER")]
        cls.reserved_groups = [get_constant("MAGPIE_ADMIN_GROUP"), get_constant("MAGPIE_ANONYMOUS_GROUP")]
        cls.test_admin = get_constant("MAGPIE_TEST_ADMIN_USERNAME")
        cls.usr = get_constant("MAGPIE_ADMIN_USER")
        cls.pwd = get_constant("MAGPIE_ADMIN_PASSWORD")

        cls.login_admin()  # re-login as needed in case test logged out the user with needed admin permissions
        # remove test service/resource if overridden by test-case class implementers
        if cls.test_resource_name:
            utils.TestSetup.delete_TestServiceResource(cls)
        if cls.test_service_name:
            utils.TestSetup.delete_TestService(cls)
        cls.extra_user_names.add(cls.test_admin)
        cls.extra_user_names.add(cls.test_user_name)
        cls.extra_group_names.add(cls.test_group_name)
        for usr in list(cls.extra_user_names):  # copy to update removed ones
            if usr not in cls.reserved_users:
                utils.TestSetup.delete_TestUser(cls, override_user_name=usr)
                if utils.TestSetup.get_Version(cls) >= TestVersion("3.13.0"):
                    utils.TestSetup.delete_TestUser(cls, override_user_name=usr, pending=True)
                cls.extra_user_names.discard(usr)
        for grp in list(cls.extra_group_names):  # copy to update removed ones
            if grp not in cls.reserved_groups:
                utils.TestSetup.delete_TestGroup(cls, override_group_name=grp)
                cls.extra_user_names.discard(grp)
        for svc in list(cls.extra_service_names):  # copy to update removed ones
            utils.TestSetup.delete_TestService(cls, override_service_name=svc)
            cls.extra_service_names.discard(svc)
        for res in list(cls.extra_resource_ids):  # copy to update removed ones
            utils.TestSetup.delete_TestResource(cls, res)
            cls.extra_resource_ids.discard(res)
        test_func = check_network_mode(utils.TestSetup.delete_TestNetworkNode, enable=True)
        for node in list(cls.extra_node_names):
            test_func(cls, override_name=node, allow_missing=True)
            cls.extra_node_names.discard(node)
        test_func = check_network_mode(utils.TestSetup.delete_TestNetworkToken, enable=True)
        for remote_user_name, node_name in list(cls.extra_network_tokens):
            test_func(cls,
                      override_remote_user_name=remote_user_name,
                      override_node_name=node_name,
                      allow_missing=True)  # should already be deleted with associated models
            cls.extra_network_tokens.discard((remote_user_name, node_name))
        test_func = check_network_mode(utils.TestSetup.delete_TestNetworkRemoteUser, enable=True)
        for remote_user_name, node_name in list(cls.extra_remote_user_names):
            test_func(cls,
                      override_remote_user_name=remote_user_name,
                      override_node_name=node_name,
                      allow_missing=True)  # should already be deleted with associated models
            cls.extra_remote_user_names.discard((remote_user_name, node_name))
        for host_port, server in list(cls.extra_remote_servers.items()):
            if server.is_running():
                server.stop()
            cls.extra_remote_servers.pop(host_port)

    @property
    def update_method(self):
        if TestVersion(self.version) >= TestVersion("2.0.0"):
            return "PATCH"
        return "PUT"

    def get_user_status_value(self, status):
        # type: (UserStatuses) -> Union[int, Str]
        """
        Return expected user status representation value in API responses.

        Older API versions returned the integer directly, which was not very descriptive.
        Newer API versions return the name.

        Does not impact request queries that support both regardless of version.
        """
        return status.name if TestVersion(self.version) >= TestVersion("3.13.0") else status.value

    @classmethod
    def setup_admin(cls):
        """
        Recreates the admin user employed for test data setup using the default Magpie administrator created at startup.

        Admin user is generated using (:attr:`BaseTestCase.usr`, :attr:`BaseTestCase.pwd`, :attr:`BaseTestCase.grp`).
        Skip the operation if those details correspond to the default Magpie administrator.
        """
        admin_grp = get_constant("MAGPIE_ADMIN_GROUP")
        admin_usr = get_constant("MAGPIE_ADMIN_USER")
        admin_pwd = get_constant("MAGPIE_ADMIN_PASSWORD")
        if not cls.usr:
            cls.usr = "unittest-admin"
        if not cls.pwd:
            cls.pwd = pseudo_random_string(20)
        if not cls.grp:
            cls.grp = admin_grp
        if cls.usr != admin_usr:
            utils.check_or_try_logout_user(cls)
            admin_headers, admin_cookies = utils.check_or_try_login_user(cls, username=admin_usr, password=admin_pwd,
                                                                         use_ui_form_submit=True)
            admin_headers.update(cls.json_headers)
            utils.TestSetup.delete_TestUser(cls, override_user_name=cls.usr,
                                            override_headers=admin_headers, override_cookies=admin_cookies)
            utils.TestSetup.create_TestUser(cls, override_user_name=cls.usr, override_password=cls.pwd,
                                            override_group_name=admin_grp,
                                            override_headers=admin_headers, override_cookies=admin_cookies)
            if cls.grp != admin_grp:
                utils.TestSetup.assign_TestUserGroup(cls, override_group_name=cls.grp, override_user_name=cls.usr,
                                                     override_headers=admin_headers, override_cookies=admin_cookies)
            utils.check_or_try_logout_user(cls)

    @classmethod
    def setup_network_attrs(cls):
        """
        Sets initial default attributes and values for use in network tests
        """
        cls.test_node_name = "node2"
        cls.test_remote_user_name = "remote_user_1"
        cls.test_node_host = get_constant("MAGPIE_TEST_REMOTE_NODE_SERVER_HOST", default_value="localhost",
                                          raise_missing=False, raise_not_set=False)
        cls.test_node_port = int(get_constant("MAGPIE_TEST_REMOTE_NODE_SERVER_PORT", default_value=2002,
                                              raise_missing=False, raise_not_set=False))
        cls.test_node_base_url = "http://{}:{}/network".format(cls.test_node_host, cls.test_node_port)
        cls.test_node_jwks_url = "http://{}:{}/network/jwks".format(cls.test_node_host, cls.test_node_port)
        cls.test_node_token_url = "http://{}:{}/network/token".format(cls.test_node_host, cls.test_node_port)
        cls.test_authorization_url = "http://{}:{}/ui/network/authorize".format(cls.test_node_host, cls.test_node_port)
        cls.test_redirect_uris = "[\"http://{}:{}/network/link\"]".format(cls.test_node_host, cls.test_node_port)

    @classmethod
    def login_admin(cls):
        """
        Login as administrator user for setup pre-test components or validation post-test execution.

        Each tests should call this method whenever appropriate considering the context (access control level) they
        should be running with, and execute proper login/logout afterwards to correctly evaluate intended behaviour.
        """
        utils.check_or_try_logout_user(cls)  # in case user changed during another test
        cls.headers, cls.cookies = utils.check_or_try_login_user(cls, username=cls.usr, password=cls.pwd)
        assert cls.headers and cls.cookies, cls.require     # nosec
        cls.headers.update(cls.json_headers)

    def setUp(self):
        self.test_app = None  # reset: each test must redefine it if a custom one is needed

    def tearDown(self):
        pass


@runner.MAGPIE_TEST_AUTH_PUBLIC
class NoAuthTestCase(BaseTestCase):
    @classmethod
    def setUpClass(cls):
        raise NotImplementedError

    @classmethod
    def tearDownClass(cls):
        super(NoAuthTestCase, cls).tearDownClass()

    def setUp(self):
        # validate on each new test-case that we are not logged in from invalid operation of some previous test
        utils.check_or_try_logout_user(self, msg="must be anonymous to evaluate this test case")

    def tearDown(self):
        super(NoAuthTestCase, self).tearDown()


class BaseAdminTestCase(BaseTestCase):
    """
    Extension of :class:`BaseTestCase` to handle test preparation/cleanup by administrator-level user.
    """
    @classmethod
    def setUpClass(cls):
        raise NotImplementedError

    @classmethod
    def tearDownClass(cls):
        super(BaseAdminTestCase, cls).tearDownClass()

    def setUp(self):
        super(BaseAdminTestCase, self).setUp()
        self.cleanup()

    def tearDown(self):
        super(BaseAdminTestCase, self).tearDown()
        self.cleanup()


@runner.MAGPIE_TEST_AUTH_ADMIN
class AdminTestCase(BaseAdminTestCase):
    """
    Extension of :class:`BaseTestCase` for specific requirements to run administrator-level user operations.
    """
    @classmethod
    def setUpClass(cls):
        raise NotImplementedError


@runner.MAGPIE_TEST_AUTH_USERS
class UserTestCase(BaseAdminTestCase):
    """
    Extension of :class:`BaseTestCase` to handle another user session than the administrator-level user.

    Employs the admin-base to setup test-data, but afterward allows switching to the non-admin user to test operations.
    """

    @classmethod
    def setUpClass(cls):
        raise NotImplementedError

    @classmethod
    def tearDownClass(cls):
        super(UserTestCase, cls).tearDownClass()

    def setUp(self):
        """
        Login as admin to setup test items from fresh start and remain logged in as admin since test cases might need to
        setup additional items. Each test **MUST** call :meth:`login_test_user` before testing when finished setup.

        Ensure that test user will have test group membership but not admin-level access.
        """
        super(UserTestCase, self).setUp()  # admin login and cleanup
        # setup minimal test user requirements
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        admin_group = get_constant("MAGPIE_ADMIN_GROUP")
        utils.TestSetup.check_UserGroupMembership(self, member=False, override_group_name=admin_group)
        utils.TestSetup.check_UserGroupMembership(self, member=True, override_group_name=self.test_group_name)

    def tearDown(self):
        utils.check_or_try_logout_user(self)

    def login_test_user(self, override_user_name=None):
        # type: (Optional[Str]) -> utils.OptionalHeaderCookiesType
        """
        Logs out any current user session and login the ``test_user_name`` instead.

        Obtain headers and cookies with session credentials of the test user (non administrator).
        The operation assumes that the test user already exists.
        Only validates that user does not have administrator privileges for integrity.

        Test headers and test cookies entries are updated in the extended class after successful execution.
        They are also returned.

        .. warning::
            Must ensure that administrator user (for setup operations) is logged out completely to avoid invalid tests.
            This is particularly important in the case of local TestApp that can store the session for one active user.

        :raises AssertionError: if test user could not be logged in or is an administrator
        """
        utils.check_or_try_logout_user(self)
        test_user = override_user_name if override_user_name is not None else self.test_user_name
        self.test_headers, self.test_cookies = utils.check_or_try_login_user(
            self, username=test_user, password=test_user, use_ui_form_submit=True)
        for header in ["Location", "Content-Type", "Content-Length"]:
            self.test_headers.pop(header, None)
        assert self.test_cookies, "Cannot test user-level access routes without logged user"
        return self.test_headers, self.test_cookies


@runner.MAGPIE_TEST_API
@six.add_metaclass(ABCMeta)
class Interface_MagpieAPI_NoAuth(NoAuthTestCase, BaseTestCase):
    # pylint: disable=C0103,invalid-name
    """
    Interface class for unittests of Magpie API. Test any operation that do not require user AuthN/AuthZ.

    Derived classes must implement :meth:`setUpClass` accordingly to generate the Magpie test application.
    """

    @classmethod
    def setUpClass(cls):
        raise NotImplementedError

    @runner.MAGPIE_TEST_LOGIN
    def test_GetSession_Anonymous(self):
        resp = utils.test_request(self, "GET", "/session", headers=self.json_headers)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["authenticated"], False)
        # current format (with below as sub-fields)
        utils.check_val_not_in("user", body)
        # pre 0.6.3, fields were directly in body
        utils.check_val_not_in("user_name", body)
        utils.check_val_not_in("user_email", body)
        utils.check_val_not_in("group_names", body)

    @runner.MAGPIE_TEST_STATUS
    def test_GetSession_InvalidTokens(self):
        """
        Invalid token in cookies must be ignored completely and return unauthorized response.
        """
        utils.warn_version(self, "session retrieval with invalid token", "3.5.0", skip=True)

        # magpie uses SHA512, which is 64 bytes, converted to HEX becomes 128 characters
        # adds 8 bytes to represent the timestamp + variable length of the user_id
        # for evaluation, let's assume that user_id is 4 char: 128 + 8 + <4> + 16-char of post-data parsing method ('!')
        user_id_len = 4
        token_data = "!userid_type:int"
        token_digest = "".join(secrets.choice(string.hexdigits) for _ in range(128 + 8 + user_id_len))
        token_name = get_constant("MAGPIE_COOKIE_NAME", default_value="auth_tkt")
        fake_token = token_digest + token_data
        fake_cookie = {token_name: fake_token}

        # test with forged cookie token
        utils.check_or_try_logout_user(self)  # just to make extra sure
        resp = utils.test_request(self, "GET", "/session", headers=self.json_headers, cookies=fake_cookie)
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_equal(body["authenticated"], False)

        # setup test user, retrieve temporarily valid token
        self.login_admin()
        test_user_name = "unittest-test-user-cookie-session"
        utils.TestSetup.delete_TestUser(self, override_user_name=test_user_name)  # in case of previous failure
        body = utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"),
                                               override_user_name=test_user_name, override_password=test_user_name)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        real_user_id = info["user_id"]

        utils.check_or_try_logout_user(self)
        _, cookies = utils.check_or_try_login_user(self, username=test_user_name, password=test_user_name)
        cookies_dict = cookies.get_dict() if hasattr(cookies, "get_dict") else cookies
        real_token = cookies_dict.get(token_name, "")  # convert to dict avoids multiple ".local[host]" domain conflict
        utils.check_val_not_equal(real_token, "", msg="expected test user token could not be found in cookies")
        token_size = 128 + 8 + len(str(real_user_id)) + len(token_data)
        utils.check_val_equal(len(real_token), token_size, msg="could not retrieve test user token")
        # validate the token actually works in normal conditions
        real_cookies = {token_name: real_token}
        resp = utils.test_request(self, "GET", "/session", headers=self.json_headers, cookies=real_cookies)  # valid
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_equal(body["user"]["user_name"], test_user_name)
        utils.check_val_equal(body["authenticated"], True)

        # remove test user to make token invalid, although it was valid just before removing the test user
        # then logout again to test that using this token to retrieve session returns unauthorized
        self.login_admin()
        utils.TestSetup.delete_TestUser(self, override_user_name=test_user_name)
        utils.check_or_try_logout_user(self)
        resp = utils.test_request(self, "GET", "/session", headers=self.json_headers, cookies=real_cookies)  # invalid
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_equal(body["authenticated"], False)

    @runner.MAGPIE_TEST_LOGIN
    def test_LoginAnonymous_Forbidden(self):
        """
        Test different login variations and ensure that ``MAGPIE_ANONYMOUS_USER`` is always blocked.
        """
        utils.warn_version(self, "Login anonymous explicitly blocked.", "3.9.0", skip=True)
        data = {
            "user_name": get_constant("MAGPIE_ANONYMOUS_USER"),
            "password": get_constant("MAGPIE_ANONYMOUS_PASSWORD")
        }
        headers = {"Accept": CONTENT_TYPE_JSON}

        resp = utils.test_request(self, "GET", s.SigninAPI.path, params=data, headers=headers, expect_errors=True)
        utils.check_response_basic_info(resp, 403, expected_method="GET")

        form = "user_name={user_name}&password={password}".format(**data)
        headers["Content-Type"] = CONTENT_TYPE_FORM
        resp = utils.test_request(self, "POST", s.SigninAPI.path, data=form, expect_errors=True)
        utils.check_response_basic_info(resp, 403, expected_method="POST")

        headers["Content-Type"] = CONTENT_TYPE_JSON
        resp = utils.test_request(self, "POST", s.SigninAPI.path, json=data, expect_errors=True)
        utils.check_response_basic_info(resp, 403, expected_method="POST")

    @runner.MAGPIE_TEST_NETWORK
    @runner.MAGPIE_TEST_LOGIN
    @utils.check_network_mode
    def test_LoginProtectedUsername_Forbidden(self):
        """
        Test different login variations and ensure that users with usernames that start with
        ``MAGPIE_NETWORK_NAME_PREFIX`` are blocked in network mode.

        .. versionadded:: 5.0
        """

        utils.warn_version(self, "Login protected usernames explicitly blocked.", "5.0.0", skip=True)
        protected_username = "{}{!s}".format(get_constant("MAGPIE_NETWORK_NAME_PREFIX"), uuid.uuid4())
        data = {
            "user_name": protected_username,
            "password": get_constant("MAGPIE_ANONYMOUS_PASSWORD")
        }
        headers = {"Accept": CONTENT_TYPE_JSON}

        resp = utils.test_request(self, "GET", s.SigninAPI.path, params=data, headers=headers, expect_errors=True)
        utils.check_response_basic_info(resp, 403, expected_method="GET")

        form = "user_name={user_name}&password={password}".format(**data)
        headers["Content-Type"] = CONTENT_TYPE_FORM
        resp = utils.test_request(self, "POST", s.SigninAPI.path, data=form, expect_errors=True)
        utils.check_response_basic_info(resp, 403, expected_method="POST")

        headers["Content-Type"] = CONTENT_TYPE_JSON
        resp = utils.test_request(self, "POST", s.SigninAPI.path, json=data, expect_errors=True)
        utils.check_response_basic_info(resp, 403, expected_method="POST")

    @runner.MAGPIE_TEST_NETWORK
    @runner.MAGPIE_TEST_LOGIN
    @utils.check_network_mode
    def test_LoginProtectedEmail_Forbidden(self):
        """
        Test different login variations and ensure that users with emails that start with
        ``MAGPIE_NETWORK_NAME_PREFIX`` are blocked in network mode.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Login protected emails explicitly blocked.", "5.0.0", skip=True)
        protected_email = get_constant("MAGPIE_NETWORK_ANONYMOUS_EMAIL_FORMAT").format(uuid.uuid4())
        data = {
            "user_name": protected_email,
            "password": get_constant("MAGPIE_ANONYMOUS_PASSWORD")
        }
        headers = {"Accept": CONTENT_TYPE_JSON}

        resp = utils.test_request(self, "GET", s.SigninAPI.path, params=data, headers=headers, expect_errors=True)
        utils.check_response_basic_info(resp, 403, expected_method="GET")

        form = "user_name={user_name}&password={password}".format(**data)
        headers["Content-Type"] = CONTENT_TYPE_FORM
        resp = utils.test_request(self, "POST", s.SigninAPI.path, data=form, expect_errors=True)
        utils.check_response_basic_info(resp, 403, expected_method="POST")

        headers["Content-Type"] = CONTENT_TYPE_JSON
        resp = utils.test_request(self, "POST", s.SigninAPI.path, json=data, expect_errors=True)
        utils.check_response_basic_info(resp, 403, expected_method="POST")

    @runner.MAGPIE_TEST_NETWORK
    @runner.MAGPIE_TEST_LOGIN
    @utils.check_network_mode(enable=False)
    def test_LoginProtectedUsername_Allowed(self):
        """
        Test different login variations and ensure that users with usernames that start with
        ``MAGPIE_NETWORK_NAME_PREFIX`` are allowed if network mode is not enabled.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Login protected usernames explicitly blocked.", "5.0.0", skip=True)
        protected_username = "{}{!s}".format(get_constant("MAGPIE_NETWORK_NAME_PREFIX"), uuid.uuid4())
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_user_name=protected_username, override_cookies=self.cookies)

        data = {
            "user_name": protected_username,
            "password": protected_username
        }
        headers = {"Accept": CONTENT_TYPE_JSON}

        resp = utils.test_request(self, "GET", s.SigninAPI.path, params=data, headers=headers, expect_errors=True)
        utils.check_response_basic_info(resp, 200, expected_method="GET")

        form = "user_name={user_name}&password={password}".format(**data)
        headers["Content-Type"] = CONTENT_TYPE_FORM
        resp = utils.test_request(self, "POST", s.SigninAPI.path, data=form, expect_errors=True)
        utils.check_response_basic_info(resp, 200, expected_method="POST")

        headers["Content-Type"] = CONTENT_TYPE_JSON
        resp = utils.test_request(self, "POST", s.SigninAPI.path, json=data, expect_errors=True)
        utils.check_response_basic_info(resp, 200, expected_method="POST")

    @runner.MAGPIE_TEST_NETWORK
    @runner.MAGPIE_TEST_LOGIN
    @utils.check_network_mode(enable=False)
    def test_LoginProtectedEmail_Allowed(self):
        """
        Test different login variations and ensure that users with emails that start with
        ``MAGPIE_NETWORK_NAME_PREFIX`` are allowed if network mode is not enabled.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Login protected emails explicitly blocked.", "5.0.0", skip=True)
        protected_email = get_constant("MAGPIE_NETWORK_ANONYMOUS_EMAIL_FORMAT").format(uuid.uuid4())
        user_name = "{!s}".format(uuid.uuid4())
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_user_name=user_name,
                                        override_email=protected_email,
                                        override_cookies=self.cookies)
        data = {
            "user_name": protected_email,
            "password": user_name
        }
        headers = {"Accept": CONTENT_TYPE_JSON}

        resp = utils.test_request(self, "GET", s.SigninAPI.path, params=data, headers=headers, expect_errors=True)
        utils.check_response_basic_info(resp, 200, expected_method="GET")

        form = "user_name={user_name}&password={password}".format(**data)
        headers["Content-Type"] = CONTENT_TYPE_FORM
        resp = utils.test_request(self, "POST", s.SigninAPI.path, data=form, expect_errors=True)
        utils.check_response_basic_info(resp, 200, expected_method="POST")

        headers["Content-Type"] = CONTENT_TYPE_JSON
        resp = utils.test_request(self, "POST", s.SigninAPI.path, json=data, expect_errors=True)
        utils.check_response_basic_info(resp, 200, expected_method="POST")

    @runner.MAGPIE_TEST_NETWORK
    @runner.MAGPIE_TEST_LOGIN
    @utils.check_network_mode
    def test_Login_NetworkToken_Authorized(self):
        """
        Test logging in with a network token.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Login with a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.check_or_try_logout_user(self)
        self.cookies = self.headers = None
        token = utils.TestSetup.create_TestNetworkToken(self)

        headers = {"Accept": CONTENT_TYPE_JSON, "Authorization": "Bearer {}".format(token["token"])}
        path = s.ProviderSigninAPI.path.format(provider_name=get_constant("MAGPIE_NETWORK_PROVIDER"))

        resp = utils.test_request(self, "GET", path, headers=headers, expect_errors=True, allow_redirects=False)
        utils.check_response_basic_info(resp, 302, expected_method="GET")

        app_or_url = utils.get_app_or_url(self)
        if isinstance(app_or_url, TestApp):
            resp_cookies = app_or_url.cookies
        else:
            resp_cookies = resp.cookies
        resp = utils.test_request(self, "GET", "/session", headers=self.json_headers, cookies=resp_cookies)
        session_json = utils.get_json_body(resp)
        utils.check_val_true(session_json.get("authenticated"))
        utils.check_val_equal(session_json.get("user", {}).get("user_name"), self.test_user_name)

    @runner.MAGPIE_TEST_NETWORK
    @runner.MAGPIE_TEST_LOGIN
    @utils.check_network_mode
    def test_Login_NetworkToken_Authorized_Anonymous(self):
        """
        Test logging in with a network token associated with an anonymous network user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Login with a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True,
                                                     override_data={"node_name": self.test_node_name,
                                                                    "remote_user_name": self.test_remote_user_name})
        utils.check_or_try_logout_user(self)
        self.cookies = self.headers = None
        token = utils.TestSetup.create_TestNetworkToken(self)

        headers = {"Accept": CONTENT_TYPE_JSON, "Authorization": "Bearer {}".format(token["token"])}
        path = s.ProviderSigninAPI.path.format(provider_name=get_constant("MAGPIE_NETWORK_PROVIDER"))

        resp = utils.test_request(self, "GET", path, headers=headers, expect_errors=True, allow_redirects=False)
        utils.check_response_basic_info(resp, 302, expected_method="GET")

        app_or_url = utils.get_app_or_url(self)
        if isinstance(app_or_url, TestApp):
            resp_cookies = app_or_url.cookies
        else:
            resp_cookies = resp.cookies
        resp = utils.test_request(self, "GET", "/session", headers=self.json_headers, cookies=resp_cookies)
        session_json = utils.get_json_body(resp)
        utils.check_val_true(session_json.get("authenticated"))
        anonymous_username = "{}{}".format(get_constant("MAGPIE_NETWORK_NAME_PREFIX"), self.test_node_name)
        utils.check_val_equal(session_json.get("user", {}).get("user_name"), anonymous_username)

    @runner.MAGPIE_TEST_NETWORK
    @runner.MAGPIE_TEST_LOGIN
    @utils.check_network_mode
    def test_Login_NetworkToken_Authorized_Refreshed(self):
        """
        Test logging in with a refreshed network token.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Login with a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.check_or_try_logout_user(self)
        self.cookies = self.headers = None
        initial_token = utils.TestSetup.create_TestNetworkToken(self)
        token = utils.TestSetup.create_TestNetworkToken(self)

        utils.check_val_not_equal(token, initial_token)

        headers = {"Accept": CONTENT_TYPE_JSON, "Authorization": "Bearer {}".format(token["token"])}
        path = s.ProviderSigninAPI.path.format(provider_name=get_constant("MAGPIE_NETWORK_PROVIDER"))

        resp = utils.test_request(self, "GET", path, headers=headers, expect_errors=True, allow_redirects=False)
        utils.check_response_basic_info(resp, 302, expected_method="GET")

        app_or_url = utils.get_app_or_url(self)
        if isinstance(app_or_url, TestApp):
            resp_cookies = app_or_url.cookies
        else:
            resp_cookies = resp.cookies
        resp = utils.test_request(self, "GET", "/session", headers=self.json_headers, cookies=resp_cookies)
        session_json = utils.get_json_body(resp)
        utils.check_val_true(bool(session_json.get("authenticated")))
        utils.check_val_equal(session_json.get("user", {}).get("user_name"), self.test_user_name)

    @runner.MAGPIE_TEST_NETWORK
    @runner.MAGPIE_TEST_LOGIN
    @utils.check_network_mode
    def test_Login_NetworkToken_Unauthorized_BadFormat(self):
        """
        Test logging in with an incorrectly formatted network token.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Login with a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.check_or_try_logout_user(self)
        self.cookies = self.headers = None

        headers = {"Accept": CONTENT_TYPE_JSON, "Authorization": "Bearer {}".format("abc123")}
        path = s.ProviderSigninAPI.path.format(provider_name=get_constant("MAGPIE_NETWORK_PROVIDER"))

        resp = utils.test_request(self, "GET", path, headers=headers, expect_errors=True, allow_redirects=False)
        utils.check_response_basic_info(resp, 401, expected_method="GET")

        app_or_url = utils.get_app_or_url(self)
        if isinstance(app_or_url, TestApp):
            resp_cookies = app_or_url.cookies
        else:
            resp_cookies = resp.cookies
        resp = utils.test_request(self, "GET", "/session", headers=self.json_headers, cookies=resp_cookies)
        session_json = utils.get_json_body(resp)
        utils.check_val_false(session_json.get("authenticated"))
        utils.check_val_equal(session_json.get("user", {}).get("user_name"), None)

    @runner.MAGPIE_TEST_NETWORK
    @runner.MAGPIE_TEST_LOGIN
    @utils.check_network_mode
    def test_Login_NetworkToken_Unauthorized_Deleted(self):
        """
        Test logging in with a deleted network token.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Login with a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.check_or_try_logout_user(self)
        self.cookies = self.headers = None
        token = utils.TestSetup.create_TestNetworkToken(self)
        utils.TestSetup.delete_TestNetworkToken(self)

        headers = {"Accept": CONTENT_TYPE_JSON, "Authorization": "Bearer {}".format(token["token"])}
        path = s.ProviderSigninAPI.path.format(provider_name=get_constant("MAGPIE_NETWORK_PROVIDER"))

        resp = utils.test_request(self, "GET", path, headers=headers, expect_errors=True, allow_redirects=False)
        utils.check_response_basic_info(resp, 401, expected_method="GET")

        app_or_url = utils.get_app_or_url(self)
        if isinstance(app_or_url, TestApp):
            resp_cookies = app_or_url.cookies
        else:
            resp_cookies = resp.cookies
        resp = utils.test_request(self, "GET", "/session", headers=self.json_headers, cookies=resp_cookies)
        session_json = utils.get_json_body(resp)
        utils.check_val_false(session_json.get("authenticated"))
        utils.check_val_equal(session_json.get("user", {}).get("user_name"), None)

    @runner.MAGPIE_TEST_NETWORK
    @runner.MAGPIE_TEST_LOGIN
    @utils.check_network_mode(enable=False)
    def test_Login_NetworkToken_Unauthorized_NetworkNotEnabled(self):
        """
        Test logging in with a network token when network mode is not enabled.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Login with a network token", "5.0.0", skip=True)

        headers = {"Accept": CONTENT_TYPE_JSON, "Authorization": "Bearer {}".format(str(uuid.uuid4()))}
        path = s.ProviderSigninAPI.path.format(provider_name=get_constant("MAGPIE_NETWORK_PROVIDER"))

        resp = utils.test_request(self, "GET", path, headers=headers, expect_errors=True, allow_redirects=False)
        utils.check_response_basic_info(resp, 404, expected_method="GET")  # provider is not found

        app_or_url = utils.get_app_or_url(self)
        if isinstance(app_or_url, TestApp):
            resp_cookies = app_or_url.cookies
        else:
            resp_cookies = resp.cookies
        resp = utils.test_request(self, "GET", "/session", headers=self.json_headers, cookies=resp_cookies)
        session_json = utils.get_json_body(resp)
        utils.check_val_false(session_json.get("authenticated"))
        utils.check_val_equal(session_json.get("user", {}).get("user_name"), None)

    @runner.MAGPIE_TEST_NETWORK
    @runner.MAGPIE_TEST_LOGIN
    @utils.check_network_mode
    def test_Login_NetworkToken_Unauthorized_BadToken(self):
        """
        Test logging in with a correctly formatted but invalid network token.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Login with a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.check_or_try_logout_user(self)
        self.cookies = self.headers = None

        headers = {"Accept": CONTENT_TYPE_JSON, "Authorization": "Bearer {}".format(str(uuid.uuid4()))}
        path = s.ProviderSigninAPI.path.format(provider_name=get_constant("MAGPIE_NETWORK_PROVIDER"))

        resp = utils.test_request(self, "GET", path, headers=headers, expect_errors=True, allow_redirects=False)
        utils.check_response_basic_info(resp, 401, expected_method="GET")

        app_or_url = utils.get_app_or_url(self)
        if isinstance(app_or_url, TestApp):
            resp_cookies = app_or_url.cookies
        else:
            resp_cookies = resp.cookies
        resp = utils.test_request(self, "GET", "/session", headers=self.json_headers, cookies=resp_cookies)
        session_json = utils.get_json_body(resp)
        utils.check_val_false(session_json.get("authenticated"))
        utils.check_val_equal(session_json.get("user", {}).get("user_name"), None)

    @runner.MAGPIE_TEST_LOGIN
    def test_Login_GetRequestFormat(self):
        """
        Validate that GET request for login returns correct metadata, and not its corresponding POST request ones.

        Tests multiple accept header formats to ensure they are also handled each time.
        """
        utils.warn_version(self, "Login with GET metadata validation.", "3.9.0", skip=True)

        self.login_admin()
        utils.TestSetup.delete_TestUser(self)
        utils.TestSetup.delete_TestGroup(self)
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        utils.check_or_try_logout_user(self)

        path = s.SigninAPI.path
        data_ok = {"user_name": self.test_user_name, "password": self.test_user_name}
        data_bad = {"user_name": self.test_user_name, "password": "random-dont-care"}
        for ctype in [CONTENT_TYPE_JSON, CONTENT_TYPE_HTML, CONTENT_TYPE_PLAIN]:
            headers = {"Accept": ctype}

            utils.check_or_try_logout_user(self)
            resp = utils.test_request(self, "GET", path, params=data_ok, headers=headers)
            utils.check_response_basic_info(resp, 200, expected_method="GET", expected_type=ctype)

            utils.check_or_try_logout_user(self)
            resp = utils.test_request(self, "GET", path, params=data_bad, headers=headers, expect_errors=True)
            utils.check_response_basic_info(resp, 401, expected_method="GET", expected_type=ctype)

    @runner.MAGPIE_TEST_LOGIN
    def test_LoginAnyOtherUser_Unauthorized(self):
        """
        Validates raised errors as unauthorized (401) for any user name.

        Any user that is not a reserved/special user name (e.g.: ``MAGPIE_ANONYMOUS_USER``), must be raised as a
        generic HTTP 401 error regardless of whether that user name really exists or not, to avoid indirect inference
        of partial user credentials using the response code.
        """
        utils.warn_version(self, "Login unauthorized ignores user name check.", "3.9.0", skip=True)

        expected = [
            # real user with bad password or non-existing user altogether return same code/message (cannot distinguish)
            (401, get_constant("MAGPIE_ADMIN_USER"), "fake-and-should-be-valid"),
            (401, "random-user-that-should-not-exist", "ignore-value-dont-care"),
        ]
        messages = set()    # equal messages should make the set filled with only one value
        for code, usr, pwd in expected:
            data = {"user_name": usr, "password": pwd}
            resp = utils.test_request(self, "POST", s.SigninAPI.path, json=data, expect_errors=True)
            body = utils.check_response_basic_info(resp, code, expected_method="POST")
            messages.add(body["detail"])
        err_msg = "Error messages should all be equal for failed login with valid formats [{}]".format(messages)
        utils.check_val_equal(len(messages), 1, msg=err_msg)

    @runner.MAGPIE_TEST_STATUS
    def test_GetVersion(self):
        resp = utils.test_request(self, "GET", "/version", headers=self.json_headers)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("db_version", body)
        utils.check_val_type(body["db_version"], six.string_types)
        utils.check_val_true(bool(body["db_version"]), msg="db_version should be non-empty")
        utils.check_val_is_in("version", body)
        utils.check_val_type(body["version"], six.string_types)
        version_parts = body["version"].split(".")
        utils.check_val_equal(len(version_parts), 3)
        # server not necessarily at latest version, ensure at least format,
        # but can't validate the number with internal variable if using remote server
        # also doesn't make sense to request the version and compare against same request accomplished here
        # so validate version number only if local
        app_or_url = utils.get_app_or_url(self)
        localhosts = ["localhost", "127.0.0.1", "0.0.0.0"]  # nosec: B104
        if isinstance(app_or_url, six.string_types) and any(loc in app_or_url for loc in localhosts):
            utils.check_val_equal(body["version"], __meta__.__version__)

    @runner.MAGPIE_TEST_STATUS
    def test_GetAPI(self):
        resp = utils.test_request(self, "GET", s.SwaggerGenerator.path, headers=self.json_headers)
        body = utils.get_json_body(resp)
        content_types = utils.get_response_content_types_list(resp)
        utils.check_val_is_in(CONTENT_TYPE_JSON, content_types)
        utils.check_val_equal(resp.status_code, 200)
        utils.check_val_is_in("info", body)
        utils.check_val_is_in("version", body["info"])
        utils.check_val_equal(body["info"]["version"], utils.TestSetup.get_Version(self, real_version=True))
        utils.check_val_is_in("paths", body)
        utils.check_val_is_in("host", body)
        utils.check_val_is_in("schemes", body)
        utils.check_val_is_in("tags", body)
        utils.check_val_is_in("basePath", body)
        utils.check_val_is_in("securityDefinitions", body)
        utils.check_val_is_in("swagger", body)
        utils.check_val_equal(body["swagger"], "2.0")

    @runner.MAGPIE_TEST_STATUS
    def test_NotAcceptableRequest(self):
        utils.warn_version(self, "Unsupported 'Accept' header returns 406 directly.", "0.10.0", skip=True)
        for path in ["/session", "/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))]:
            resp = utils.test_request(self, "GET", path, expect_errors=True,
                                      headers={"Accept": "application/pdf"})  # anything not supported
            utils.check_response_basic_info(resp, expected_code=406, version=self.version)

    @runner.MAGPIE_TEST_STATUS
    def test_AcceptHeaderFormatQuery(self):
        warn_msg = "Request desired response content-type from 'Accept' header or 'format' query ."
        utils.warn_version(self, warn_msg, "2.0.0", skip=True)

        # using Accept header
        resp = utils.test_request(self, "GET", "/session", headers={"Accept": CONTENT_TYPE_JSON})
        body = utils.check_response_basic_info(resp, expected_type=CONTENT_TYPE_JSON)
        utils.check_val_type(body, dict)
        resp = utils.test_request(self, "GET", "/session", headers={"Accept": CONTENT_TYPE_TXT_XML})
        body = utils.check_response_basic_info(resp, expected_type=CONTENT_TYPE_TXT_XML)
        utils.check_val_is_in("<?xml", body)
        resp = utils.test_request(self, "GET", "/session", headers={"Accept": CONTENT_TYPE_HTML})
        body = utils.check_response_basic_info(resp, expected_type=CONTENT_TYPE_HTML)
        utils.check_val_is_in("<html>", body)

        # using format query
        resp = utils.test_request(self, "GET", "/session?format=json", headers={"Accept": ""})
        body = utils.check_response_basic_info(resp, expected_type=CONTENT_TYPE_JSON)
        utils.check_val_type(body, dict)
        resp = utils.test_request(self, "GET", "/session?format=xml", headers={"Accept": ""})
        body = utils.check_response_basic_info(resp, expected_type=CONTENT_TYPE_TXT_XML)
        utils.check_val_is_in("<?xml", body)
        resp = utils.test_request(self, "GET", "/session?format=html", headers=None)
        body = utils.check_response_basic_info(resp, expected_type=CONTENT_TYPE_HTML)
        utils.check_val_is_in("<html>", body)

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_STATUS
    @runner.MAGPIE_TEST_REGISTRATION
    def test_RegisterDiscoverableGroup_Unauthorized(self):
        """
        Not logged-in user cannot update membership to group although group is discoverable.
        """
        utils.warn_version(self, "User registration views not yet available.", "2.0.0", skip=True)
        resp = utils.test_request(self, "GET", "/register/groups", headers=self.json_headers, expect_errors=True)
        body = utils.check_response_basic_info(resp, 401)
        utils.check_val_not_in("group_names", body)

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_STATUS
    @runner.MAGPIE_TEST_REGISTRATION
    def test_UnregisterDiscoverableGroup_Unauthorized(self):
        """
        Not logged-in user cannot remove membership to group although group is discoverable.
        """
        utils.warn_version(self, "User registration views not yet available.", "2.0.0", skip=True)
        path = "/register/groups/random-group"
        resp = utils.test_request(self, "DELETE", path, headers=self.json_headers, expect_errors=True)
        utils.check_response_basic_info(resp, 401, expected_method="DELETE")

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_STATUS
    @runner.MAGPIE_TEST_REGISTRATION
    def test_ViewDiscoverableGroup_Unauthorized(self):
        """
        Not logged-in user cannot view group although group is discoverable.
        """
        utils.warn_version(self, "User registration views not yet available.", "2.0.0", skip=True)
        # login to setup test data
        utils.check_or_try_logout_user(self)
        self.headers, self.cookies = utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        self.headers.update(self.json_headers)

        # setup some actual discoverable group to ensure the error is not caused by some misinterpreted response
        self.extra_group_names.add(self.test_group_name)
        group_data = {"group_name": self.test_group_name, "discoverable": True}
        utils.TestSetup.delete_TestGroup(self, override_group_name=self.test_group_name)
        utils.TestSetup.create_TestGroup(self, override_data=group_data)
        utils.check_or_try_logout_user(self)  # re-logout to test

        path = "/register/groups/{}".format(self.test_group_name)
        resp = utils.test_request(self, "DELETE", path, headers=self.json_headers, expect_errors=True)
        utils.check_response_basic_info(resp, 401, expected_method="DELETE")

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_STATUS
    @runner.MAGPIE_TEST_REGISTRATION
    def test_ListDiscoverableGroup_Unauthorized(self):
        """
        Not logged-in user cannot list group names although groups are discoverable.
        """
        utils.warn_version(self, "User registration views not yet available.", "2.0.0", skip=True)
        resp = utils.test_request(self, "GET", "/register/groups", headers=self.json_headers, expect_errors=True)
        utils.check_response_basic_info(resp, 401)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_STATUS
    def test_GetUser_ReservedKeyword_Anonymous_Allowed(self):
        """
        Not logged-in user is allowed to get information about unauthenticated user with explicit user-name.
        """
        anonymous = get_constant("MAGPIE_ANONYMOUS_USER")
        path = "/users/{}".format(anonymous)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers)
        body = utils.check_response_basic_info(resp)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_equal(info["user_name"], anonymous)
        utils.check_val_not_in("user_id", info)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_STATUS
    def test_GetUser_ReservedKeyword_LoggedUser_InvalidNotGlobed(self):
        """
        Test that logged user special keyword with more characters doesn't get incorrectly interpreted.

        Older version bug would infer the logged user keyword although path variable was not *exactly* equal to it.
        """
        utils.warn_version(self, "validation of complete logged user keyword", "2.0.0", skip=True)
        path = "/users/{}{}".format(get_constant("MAGPIE_LOGGED_USER"), "extra")
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, expect_errors=True)
        utils.check_response_basic_info(resp, 404)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_STATUS
    def test_GetUser_ReservedKeyword_LoggedUser_Allowed(self):
        """
        Not logged-in user is allowed to get information about unauthenticated user with implicit special keyword.
        """
        anonymous = get_constant("MAGPIE_ANONYMOUS_USER")
        path = "/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))
        resp = utils.test_request(self, "GET", path, headers=self.json_headers)
        body = utils.check_response_basic_info(resp)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_equal(info["user_name"], anonymous)
        utils.check_val_not_in("user_id", info)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_STATUS
    def test_GetUser_OtherUser_Unauthorized(self):
        """
        Not logged-in user is not allowed to get information about any other user.
        """
        # login to setup test data, then re-logout to test
        self.headers, self.cookies = utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        self.headers.update(self.json_headers)
        utils.TestSetup.delete_TestUser(self)
        body = utils.TestSetup.create_TestUser(self, override_group_name=None)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_or_try_logout_user(self)

        path = "/users/{}".format(info["user_name"])
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=401)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_STATUS
    def test_UpdateUser_ReservedKeyword_Anonymous_Unauthorized(self):
        """
        Not logged-in user is not allowed to update "own" information as it doesn't represent an actual user account.
        """
        anonymous = get_constant("MAGPIE_ANONYMOUS_USER")
        path = "/users/{}".format(anonymous)
        data = {"user_name": anonymous + "-updated-name"}
        resp = utils.test_request(self, self.update_method, path, json=data, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=401, expected_method=self.update_method)

        # login to validate user was not updated
        self.headers, self.cookies = utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        utils.TestSetup.get_UserInfo(self, override_username=anonymous)  # if found, no update was applied

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_STATUS
    def test_UpdateUser_ReservedKeyword_LoggedUser_Unauthorized(self):
        """
        Not logged-in user resolved via logged-user special keyword is not allowed to update "own" information as it
        does not correspond to an actual user account.
        """
        anonymous = get_constant("MAGPIE_ANONYMOUS_USER")
        logged = get_constant("MAGPIE_LOGGED_USER")
        path = "/users/{}".format(logged)
        data = {"user_name": logged + "-updated-name"}
        resp = utils.test_request(self, self.update_method, path, json=data, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=401, expected_method=self.update_method)

        # login to validate user was not updated (check explicit anonymous since logged-user points to it during update)
        self.headers, self.cookies = utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        utils.TestSetup.get_UserInfo(self, override_username=anonymous)  # if found, no update was applied

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_STATUS
    def test_UpdateUser_OtherUser_Unauthorized(self):
        # login to setup test data, then re-logout to test
        self.headers, self.cookies = utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        self.headers.update(self.json_headers)
        utils.TestSetup.delete_TestUser(self)
        body = utils.TestSetup.create_TestUser(self, override_group_name=None)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_or_try_logout_user(self)

        path = "/users/{}".format(info["user_name"])
        new_user_name = "{}-updated-name".format(info["user_name"])
        self.extra_user_names.add(new_user_name)
        data = {"user_name": new_user_name}
        resp = utils.test_request(self, self.update_method, path, json=data, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=401, expected_method=self.update_method)

        # login to validate user was not updated
        self.headers, self.cookies = utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        utils.TestSetup.get_UserInfo(self, override_username=self.test_user_name)  # if found, no update was applied

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_STATUS
    def test_DeleteUser_ReservedKeyword_Anonymous_Unauthorized(self):
        """
        Not logged-in user is not allowed to delete his own account as it doesn't represent an actual user account.
        """
        anonymous = get_constant("MAGPIE_ANONYMOUS_USER")
        path = "/users/{}".format(anonymous)
        resp = utils.test_request(self, "DELETE", path, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=401, expected_method="DELETE")

        # login to validate user was not updated
        self.headers, self.cookies = utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        utils.TestSetup.get_UserInfo(self, override_username=anonymous)  # if found, no update was applied

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_STATUS
    def test_DeleteUser_ReservedKeyword_Admin_Unauthorized(self):
        """
        Not logged-in user is not allowed to delete the special admin user.
        """
        admin = get_constant("MAGPIE_ADMIN_USER")
        path = "/users/{}".format(admin)
        resp = utils.test_request(self, "DELETE", path, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=401, expected_method="DELETE")

        # login to validate user was not updated
        self.headers, self.cookies = utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        utils.TestSetup.get_UserInfo(self, override_username=admin)  # if found, no update was applied

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_STATUS
    def test_DeleteUser_OtherUser_Unauthorized(self):
        """
        Not logged-in user is not allowed to delete any other user.
        """
        # login to setup test data, then re-logout to test
        self.headers, self.cookies = utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        self.headers.update(self.json_headers)
        utils.TestSetup.delete_TestUser(self)
        body = utils.TestSetup.create_TestUser(self, override_group_name=None)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_or_try_logout_user(self)

        path = "/users/{}".format(info["user_name"])
        resp = utils.test_request(self, "DELETE", path, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=401, expected_method="DELETE")

        # login to validate user was not updated
        self.headers, self.cookies = utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        utils.TestSetup.get_UserInfo(self, override_username=self.test_user_name)  # if found, no deletion was applied

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkToken(self):
        """
        Test get a network token.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Acquire a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.check_or_try_logout_user(self)
        self.cookies = self.headers = None
        token = utils.TestSetup.create_TestNetworkToken(self)
        utils.check_val_true(bool(token.get("token")))

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkToken_Create_AnonymousUser(self):
        """
        Test creating network token for an anonymous user and check that the anonymous remote user is created as well.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.check_or_try_logout_user(self)
        self.cookies = self.headers = None
        utils.TestSetup.create_TestNetworkToken(self)

        self.login_admin()
        resp = utils.test_request(self, "GET", "/network/nodes/{}/remote_users/{}".format(self.test_node_name,
                                                                                          self.test_remote_user_name),
                                  headers=self.headers, cookies=type(self).cookies)
        json_body = utils.get_json_body(resp)
        anon_user_name = "{}{}".format(get_constant("MAGPIE_NETWORK_NAME_PREFIX"), self.test_node_name)
        utils.check_val_equal(json_body.get("user_name"), anon_user_name)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkToken_InvalidNode(self):
        """
        Test do not get a network token if the associated node doesn't exist.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Acquire a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.check_or_try_logout_user(self)
        self.cookies = self.headers = None
        token = utils.TestSetup.create_TestNetworkToken(self, override_node_name="some_other_node", expect_errors=True)
        utils.check_val_equal(token.get("token"), None)
        utils.check_val_equal(token.get("code"), 404)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkToken_InvalidNodeCredentials(self):
        """
        Test do not get a network token if the associated node exists but has invalid/missing
        JSON web keys.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Acquire a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_jwks_url="http://example.com/jwks")
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.check_or_try_logout_user(self)
        self.cookies = self.headers = None
        token = utils.TestSetup.create_TestNetworkToken(self, expect_errors=True)
        utils.check_val_equal(token.get("token"), None)
        utils.check_val_equal(token.get("code"), 500)
        utils.check_val_equal(token.get("call", {}).get("exception"), "PyJWKClientConnectionError")

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_DeleteNetworkToken(self):
        """
        Test delete a network token.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.check_or_try_logout_user(self)
        self.cookies = self.headers = None
        utils.TestSetup.create_TestNetworkToken(self)
        utils.TestSetup.delete_TestNetworkToken(self)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_DeleteNetworkToken_NotRemoteUser(self):
        """
        Test delete a network token but not the associated NetworkRemoteUser.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.check_or_try_logout_user(self)
        utils.TestSetup.create_TestNetworkToken(self)
        utils.TestSetup.delete_TestNetworkToken(self)

        resp = utils.test_request(self, "GET", "/network/remote_users", cookies=self.cookies, headers=self.headers)
        json_body = utils.get_json_body(resp)
        utils.check_val_equal(json_body.get("remote_users", [{}])[0].get("remote_user_name"),
                              self.test_remote_user_name)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_DeleteNetworkToken_And_AnonymousUser(self):
        """
        Test delete a network token for an anonymous user and check that the anonymous remote user is deleted as well.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkToken(self, override_cookies={}, override_headers={})
        utils.TestSetup.delete_TestNetworkToken(self, override_cookies={}, override_headers={})

        resp = utils.test_request(self, "GET", "/network/remote_users", cookies=self.cookies, headers=self.headers)
        json_body = utils.get_json_body(resp)
        utils.check_val_false(bool(json_body["remote_users"]))

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_DeleteNetworkToken_InvalidNode(self):
        """
        Test do not delete a network token if the node doesn't match.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.check_or_try_logout_user(self)
        self.cookies = self.headers = None
        utils.TestSetup.create_TestNetworkToken(self)
        resp = utils.TestSetup.delete_TestNetworkToken(self, override_node_name="some_other_node", allow_missing=True)
        utils.check_response_basic_info(resp, expected_code=404, expected_method="DELETE")

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_DeleteNetworkToken_InvalidRemoteUser(self):
        """
        Test do not delete a network token if the node doesn't match.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete a network token", "5.0.0", skip=True)
        self.login_admin()
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.check_or_try_logout_user(self)
        self.cookies = self.headers = None
        utils.TestSetup.create_TestNetworkToken(self)
        resp = utils.TestSetup.delete_TestNetworkToken(self, override_remote_user_name="some_other_user",
                                                       allow_missing=True)
        utils.check_response_basic_info(resp, expected_code=404, expected_method="DELETE")

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetJSONWebKeySet(self):
        """
        Test get a valid JSON Web Key Set.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Get a valid JSON Web Key Set", "5.0.0", skip=True)
        resp = utils.test_request(self, "GET", "/network/jwks")
        utils.check_response_basic_info(resp)
        json_body = utils.get_json_body(resp)
        utils.check_val_true(bool(json_body.get("keys")))
        for key in json_body["keys"]:
            utils.check_val_equal(key.get("kty"), "RSA")
            utils.check_val_true(bool(key.get("kid")))
            utils.check_val_true(bool(key.get("n")))
            utils.check_val_true(bool(key.get("e")))


@runner.MAGPIE_TEST_API
@six.add_metaclass(ABCMeta)
class Interface_MagpieAPI_UsersAuth(UserTestCase, BaseTestCase):
    # pylint: disable=C0103,invalid-name
    """
    Interface class for unittests of Magpie API. Test any operation that require at least logged user AuthN/AuthZ.

    Derived classes must implement :meth:`setUpClass` accordingly to generate the Magpie test application.

    .. warning::
        After base setup completes, the remembered cookies are admin-level to allow setup of more specific test items
        per test case. It is necessary to call :meth:`login_test_user` after all setup data is completed in order to
        actually evaluate non-admin-level operations.

    .. seealso::
        - :meth:`UserTestCase.setUp`
        - :meth:`UserTestCase.login_test_user`
    """

    @classmethod
    def setUpClass(cls):
        raise NotImplementedError

    def login_test_user(self, override_user_name=None):
        """
        Apply JSON headers on top of login headers for API calls.
        """
        UserTestCase.login_test_user(self, override_user_name=override_user_name)
        self.test_headers.update(self.json_headers)
        return self.test_headers, self.test_cookies

    @runner.MAGPIE_TEST_LOGIN
    def test_PostSignin_EmailAsUsername(self):
        """
        User is allowed to use its email as username for login.
        """
        UserTestCase.login_test_user(self)
        info = utils.TestSetup.get_UserInfo(self,
                                            override_headers=self.test_headers,
                                            override_cookies=self.test_cookies)
        utils.check_val_is_in(self.test_user_name, info["email"])
        utils.check_or_try_logout_user(self)
        data = {"user_name": info["email"], "password": self.test_user_name}
        resp = utils.test_request(self, "POST", "/signin", data=data, headers=self.json_headers, cookies={})
        body = utils.check_response_basic_info(resp, expected_method="POST")
        utils.check_val_equal(body["detail"], s.Signin_POST_OkResponseSchema.description)

    @runner.MAGPIE_TEST_LOGIN
    def test_PostSignin_MissingCredentials(self):
        """
        Signin attempt with missing returns bad request, not internal server error nor.
        """
        # warn for new check, but don't skip lower version as it should work in previous releases
        utils.warn_version(self, "signin missing credentials field validation", "2.0.0", skip=False)
        utils.check_or_try_logout_user(self)

        data = {"user_name": self.usr}  # missing required password
        resp = utils.test_request(self, "POST", "/signin", data=data, expect_errors=True,
                                  headers=self.json_headers, cookies={})
        if TestVersion(self.version) >= TestVersion("3.0"):
            code = 422
        elif TestVersion(self.version) >= TestVersion("2.0"):
            code = 400
        else:
            code = 401
        utils.check_response_basic_info(resp, expected_method="POST", expected_code=code)

    @runner.MAGPIE_TEST_LOGIN
    def test_GetSignin_UsingParameters(self):
        """
        User is allowed to use its email as username for login.
        """
        utils.warn_version(self, "signin using query parameters", "2.0.0", skip=True)
        utils.check_or_try_logout_user(self)

        queries = {"user_name": self.test_user_name, "password": self.test_user_name}
        resp = utils.test_request(self, "GET", "/signin", params=queries, headers={}, cookies={})
        body = utils.check_response_basic_info(resp)
        utils.check_val_equal(body["detail"], s.Signin_POST_OkResponseSchema.description)  # same as POST (redirect)

        resp_headers = getattr(resp, "headers", None)
        resp_cookies = getattr(resp, "cookies", None)
        resp = utils.test_request(self, "GET", "/session", headers=resp_headers, cookies=resp_cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_equal(body["authenticated"], True)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_equal(info["user_name"], self.test_user_name)

    def run_UpdateUsers_email_update_itself(self, user_path_variable):
        """
        Session user is allowed to update its own information via logged user path or corresponding user-name path.

        .. seealso::
            - :meth:`Interface_MagpieAPI_AdminAuth.test_UpdateUser_ReservedKeyword_LoggedUser`
        """
        self.login_test_user()

        # update existing user name
        new_email = "some-random-email@unittest.com"
        data = {"email": new_email}
        path = "/users/{usr}".format(usr=user_path_variable)
        resp = utils.test_request(self, self.update_method, path, data=data,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 200, expected_method=self.update_method)

        # validate change
        info = utils.TestSetup.get_UserInfo(self,
                                            override_headers=self.test_headers,
                                            override_cookies=self.test_cookies)
        utils.check_val_equal(info["email"], new_email)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    def test_UpdateUsers_email_ReservedKeyword_LoggedUser(self):
        utils.warn_version(self, "user update its own information", "2.0.0", skip=True)
        self.run_UpdateUsers_email_update_itself(get_constant("MAGPIE_LOGGED_USER"))

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUsers_email_MatchingUserName_LoggedUser(self):
        utils.warn_version(self, "user update its own information", "2.0.0", skip=True)
        self.run_UpdateUsers_email_update_itself(self.test_user_name)

    def run_UpdateUsers_password_update_itself(self, user_path_variable):
        """
        Session user is allowed to update its own information via logged user path or corresponding user-name path.

        .. seealso::
            - :meth:`Interface_MagpieAPI_AdminAuth.test_UpdateUser_ReservedKeyword_LoggedUser`
        """
        self.login_test_user()

        old_password = self.test_user_name
        new_password = "n0t-SO-ez-2-Cr4cK"  # nosec
        data = {"password": new_password}
        path = "/users/{usr}".format(usr=user_path_variable)
        resp = utils.test_request(self, self.update_method, path, json=data,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 200, expected_method=self.update_method)
        utils.check_or_try_logout_user(self)

        # validate that the new password is effective
        headers, cookies = utils.check_or_try_login_user(
            self, username=self.test_user_name, password=new_password, use_ui_form_submit=True)
        resp = utils.test_request(self, "GET", "/session", headers=headers, cookies=cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["authenticated"], True)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_equal(info["user_name"], self.test_user_name)
        utils.check_or_try_logout_user(self)

        # validate that previous password is ineffective
        headers, cookies = utils.check_or_try_login_user(
            self, username=self.test_user_name, password=old_password,
            use_ui_form_submit=True, expect_errors=True)
        resp = utils.test_request(self, "GET", "/session", headers=headers, cookies=cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["authenticated"], False)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    def test_UpdateUsers_password_ReservedKeyword_LoggedUser(self):
        utils.warn_version(self, "user update its own information", "2.0.0", skip=True)
        self.run_UpdateUsers_password_update_itself(get_constant("MAGPIE_LOGGED_USER"))

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUsers_password_MatchingUserName_LoggedUser(self):
        utils.warn_version(self, "user update its own information", "2.0.0", skip=True)
        self.run_UpdateUsers_password_update_itself(self.test_user_name)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUsers_password_Forbidden_UpdateOthers(self):
        """
        Although session user is allowed to update its own information, insufficient permissions (not admin) forbids
        that user to update other user's information.

        .. seealso::
            - :meth:`Interface_MagpieAPI_AdminAuth.test_UpdateUser_ReservedKeyword_LoggedUser`
        """
        utils.warn_version(self, "user update its own information", "2.0.0", skip=True)
        other_user_name = "unittest-user-auth_other-user-username"
        self.extra_user_names.add(other_user_name)
        utils.TestSetup.delete_TestUser(self, override_user_name=other_user_name)
        utils.TestSetup.create_TestUser(self,
                                        override_user_name=other_user_name,
                                        override_password=other_user_name)
        self.login_test_user()

        new_password = "n0t-SO-ez-2-Cr4cK"  # nosec
        data = {"password": new_password}
        path = "/users/{usr}".format(usr=other_user_name)
        resp = utils.test_request(self, self.update_method, path, json=data, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 403, expected_method=self.update_method)

        # validate that logged user password was not randomly updated
        # make sure we clear any potential leftover cookies by re-login
        utils.check_or_try_logout_user(self)
        headers, cookies = utils.check_or_try_login_user(
            self, username=self.test_user_name, password=self.test_user_name, use_ui_form_submit=True)
        resp = utils.test_request(self, "GET", "/session", headers=headers, cookies=cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["authenticated"], True)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_equal(info["user_name"], self.test_user_name)

        # validate that the new password was not applied to other user
        utils.check_or_try_logout_user(self)
        headers, cookies = utils.check_or_try_login_user(
            self, username=other_user_name, password=other_user_name, use_ui_form_submit=True)
        resp = utils.test_request(self, "GET", "/session", headers=headers, cookies=cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["authenticated"], True)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_equal(info["user_name"], other_user_name)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    def test_UpdateUsers_username_Forbidden_ReservedKeyword_LoggedUser(self):
        """
        Logged user is not allowed to update its user name to reserved keyword.
        """
        self.login_test_user()
        logged = get_constant("MAGPIE_LOGGED_USER")
        data = {"user_name": logged}
        path = "/users/{}".format(logged)
        resp = utils.test_request(self, self.update_method, path, json=data, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 403, expected_method=self.update_method)
        info = utils.TestSetup.get_UserInfo(self,
                                            override_headers=self.test_headers,
                                            override_cookies=self.test_cookies)
        utils.check_val_equal(info["user_name"], self.test_user_name)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUsers_username_Forbidden_AnyNonAdmin(self):
        """
        Non-admin level user is not permitted to update its own user name.

        .. seealso::
            - :meth:`Interface_MagpieAPI_AdminAuth.test_UpdateUser_username`
        """
        new_user_name = self.test_user_name + "new-user-name"
        self.extra_user_names.add(new_user_name)
        utils.TestSetup.delete_TestUser(self, override_user_name=new_user_name)
        self.login_test_user()

        data = {"user_name": new_user_name}
        path = "/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))
        resp = utils.test_request(self, self.update_method, path, json=data, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 403, expected_method=self.update_method)
        info = utils.TestSetup.get_UserInfo(self,
                                            override_headers=self.test_headers,
                                            override_cookies=self.test_cookies)
        utils.check_val_equal(info["user_name"], self.test_user_name)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUsers_username_Forbidden_UpdateOthers(self):
        """
        Logged user is not allowed to update any other user's name.

        .. seealso::
            - :meth:`Interface_MagpieAPI_AdminAuth.test_UpdateUser_username`
        """
        other_user_name = "unittest-user-auth_other-user-username"
        self.extra_user_names.add(other_user_name)
        utils.TestSetup.delete_TestUser(self, override_user_name=other_user_name)
        utils.TestSetup.create_TestUser(self,
                                        override_user_name=other_user_name,
                                        override_password=other_user_name)
        self.login_test_user()

        # actual test
        # does not even matter if other user exists or not, forbidden should be raised as soon as user mismatches
        new_test_user_name = other_user_name + "new-user-name"
        self.extra_user_names.add(new_test_user_name)
        data = {"user_name": new_test_user_name}
        path = "/users/{}".format(other_user_name)
        resp = utils.test_request(self, self.update_method, path, data=data, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 403, expected_method=self.update_method)

        # valid other user not updated by test user, with admin access (if name not updated, it should be found)
        utils.check_or_try_logout_user(self)
        utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        resp = utils.test_request(self, "GET", path, cookies=self.cookies, headers=self.json_headers)
        utils.check_response_basic_info(resp)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUsers_status_Forbidden_AnyNonAdmin(self):
        """
        Test that user status updates can only be executed by an administrator.

        .. seealso::
            - :meth:`Interface_MagpieAPI_AdminAuth.test_UpdateUser_status`
        """
        utils.warn_version(self, "User update status", "3.9.0", skip=True)

        test_user1 = "test-user-{}".format(uuid.uuid4())
        test_user2 = "test-user-{}".format(uuid.uuid4())
        utils.TestSetup.create_TestUser(self, override_user_name=test_user1)
        utils.TestSetup.create_TestUser(self, override_user_name=test_user2)
        webhook_update_error_status(test_user1)
        self.login_test_user(override_user_name=test_user1)

        data = {"status": UserStatuses.OK.value}
        path = "/users/{}".format(test_user1)  # try update its own status to 'OK' when it was bad
        resp = utils.test_request(self, self.update_method, path, data=data, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 403, expected_method=self.update_method)

        data = {"status": UserStatuses.WebhookError.value}
        path = "/users/{}".format(test_user2)  # try update other user's status to be considered bad
        resp = utils.test_request(self, self.update_method, path, data=data, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 403, expected_method=self.update_method)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUsers_PartiallyAllowedFields_Forbidden_AnyNonAdmin(self):
        """
        Validate that update operation gets completely forbidden even if *some* fields are allowed update.

        For instance, any non-admin logged user can update its own password, but cannot update its own name or status.
        If a request is made with both new password, and name and/or status, the request must be forbidden altogether.
        """
        utils.warn_version(self, "User update status missing to validate combined operation", "3.9.0", skip=True)

        test_user = "test-user-{}".format(uuid.uuid4())
        utils.TestSetup.create_TestUser(self, override_user_name=test_user)
        # update status only available after this version
        if TestVersion(self.version) >= TestVersion("3.9"):
            webhook_update_error_status(test_user)
        self.login_test_user(override_user_name=test_user)

        data = {
            "user_name": test_user + "-new-name",       # forbidden by non-admin
            "password": test_user + "-new-password"     # allowed if it was by itself, but not with user name
        }
        path = "/users/{}".format(test_user)
        resp = utils.test_request(self, self.update_method, path, data=data, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 403, expected_method=self.update_method)

        # update status only available after this version
        if TestVersion(self.version) >= TestVersion("3.9"):
            data = {
                "status": UserStatuses.OK.value,       # forbidden by non-admin
                "password": test_user + "-new-password"  # allowed if it was by itself, but not with user name
            }
            resp = utils.test_request(self, self.update_method, path, data=data, expect_errors=True,
                                      headers=self.test_headers, cookies=self.test_cookies)
            utils.check_response_basic_info(resp, 403, expected_method=self.update_method)

    @runner.MAGPIE_TEST_USERS
    def test_DeleteUser_DeleteSelf(self):
        """
        Logged user is allowed to delete his own account.
        """
        utils.warn_version(self, "Delete the logged user's own account", "3.5.0", skip=True)

        # login as test user and delete its own account
        self.login_test_user()
        path = "/users/{usr}".format(usr=self.test_user_name)
        resp = utils.test_request(self, "DELETE", path, headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 200, expected_method="GET")

        # verify if user cannot log back in
        resp = utils.test_request(self, "POST", "/signin", headers=self.json_headers, cookies={},
                                  expect_errors=True,
                                  data={"user_name": self.test_user_name, "password": self.test_user_name})
        utils.check_response_basic_info(resp, 401, expected_method="POST")

        # login as admin and validate if test user doesn't exist
        utils.test_request(self, "POST", "/signin", headers=self.json_headers, cookies={},
                           data={"user_name": self.usr, "password": self.pwd})
        utils.TestSetup.check_NonExistingTestUser(self)

    @runner.MAGPIE_TEST_USERS
    def test_DeleteUser_Forbidden_DeleteOthers(self):
        """
        Logged user is not allowed to delete other users.
        """
        # Create another user that the test user will try to delete
        other_user = self.test_user_name + "-other"
        utils.TestSetup.delete_TestUser(self, override_user_name=other_user)
        utils.TestSetup.create_TestUser(self, override_user_name=other_user)

        # login as test user and try deleting the other account
        self.login_test_user()
        path = "/users/{usr}".format(usr=other_user)
        resp = utils.test_request(self, "DELETE", path, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        # validate the request is forbidden
        utils.check_response_basic_info(resp, 403, expected_method="DELETE")

    @runner.MAGPIE_TEST_USERS
    def test_DeleteUser_Forbidden_ReservedKeyword_Admin(self):
        """
        Logged user is not allowed to delete special admin user.
        """
        # login as test user and try deleting the other account
        self.login_test_user()
        path = "/users/{usr}".format(usr=get_constant("MAGPIE_ADMIN_USER"))
        resp = utils.test_request(self, "DELETE", path, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        # validate the request is forbidden
        utils.check_response_basic_info(resp, 403, expected_method="DELETE")

    @runner.MAGPIE_TEST_USERS
    def test_DeleteUser_Forbidden_ReservedKeyword_Anonymous(self):
        """
        Logged user is not allowed to delete special anonymous user.
        """
        # login as test user and try deleting the other account
        self.login_test_user()
        path = "/users/{usr}".format(usr=get_constant("MAGPIE_ANONYMOUS_USER"))
        resp = utils.test_request(self, "DELETE", path, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        # validate the request is forbidden
        utils.check_response_basic_info(resp, 403, expected_method="DELETE")

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_GROUPS
    def test_PostUserGroup_Forbidden_SelfAssignMembership(self):
        """
        Non-admin level user cannot change its own group memberships nor any other user's group memberships.

        Non-admin user should only be able to change is own discoverable groups memberships through register routes,
        but not through this route which also accesses non-public groups for admin-only management.

        .. seealso::
            - :meth:`Interface_MagpieAPI_AdminAuth.test_PostUserGroup_AllowAdmin_SelfAssignMembership`
            - :meth:`Interface_MagpieAPI_UsersAuth.test_RegisterDiscoverableGroup`
        """
        test_group_name = "unittest-users-auth_new-group-self-assign"
        self.extra_group_names.add(test_group_name)
        utils.TestSetup.delete_TestGroup(self, override_group_name=test_group_name)  # in case of failing previous run
        utils.TestSetup.create_TestGroup(self, override_group_name=test_group_name)
        self.login_test_user()

        path = "/users/{}/groups".format(self.test_user_name)
        data = {"group_name": test_group_name}
        resp = utils.test_request(self, "POST", path, data=data, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, expected_method="POST", expected_code=403)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    def test_PostUserResourcesPermissions_Forbidden(self):
        """
        Logged user without administrator access is not allowed to add resource permissions for itself.
        """
        utils.TestSetup.create_TestService(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        body = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        self.login_test_user()

        res_id = body["resource_id"]
        perm = Permission.READ.value
        data = {"permission_name": perm}
        path = "/users/{}/resources/{}/permissions".format(get_constant("MAGPIE_LOGGED_USER"), res_id)
        resp = utils.test_request(self, "POST", path, data=data, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 403, expected_method="POST")
        path = "/users/{}/resources/{}/permissions".format(self.test_user_name, res_id)
        resp = utils.test_request(self, "GET", path, cookies=self.cookies, headers=self.json_headers)
        body = utils.check_response_basic_info(resp)
        utils.check_val_not_in(perm, body["permission_names"])

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_SERVICES
    def test_GetUserServices_AllowedItself(self):
        """
        Validate that non-admin user can view services it has access to.

        Verifies access both when referenced to explicitly (by user-name) in path variable, and by logged user keyword.
        Without ``cascade`` query, user needs to have direct service permissions for it to be listed it in response.
        Otherwise nothing would be returned (i.e.: children resources are not searched for further permissions).

        .. seealso::
            - :meth:`Interface_MagpieAPI_UsersAuth.test_GetUserServices_ForbiddenOther`
            - :meth:`Interface_MagpieAPI_AdminAuth.test_GetUserServices_Cascade`
            - :meth:`Interface_MagpieAPI_AdminAuth.test_GetUserServices_CascadeAndInherited`
            - :meth:`Interface_MagpieAPI_AdminAuth.test_GetUserServices_Inherited`
        """
        body = utils.TestSetup.create_TestService(self)
        info = utils.TestSetup.create_TestUserResourcePermission(self, resource_info=body)
        usr_svc_perm = info["permission_name"]
        self.login_test_user()
        expected_usr_svc_perms = utils.TestSetup.get_PermissionNames(self, usr_svc_perm)

        for user_path in [self.test_user_name, get_constant("MAGPIE_LOGGED_USER")]:
            path = "/users/{}/services".format(user_path)
            resp = utils.test_request(self, "GET", path, headers=self.test_headers, cookies=self.test_cookies)
            body = utils.check_response_basic_info(resp)
            utils.check_val_is_in("services", body)
            utils.check_val_is_in(self.test_service_type, body["services"])
            utils.check_val_equal(len(body["services"]), 1,
                                  msg="Only unique service with immediate user permission should be listed in types.")
            utils.check_val_is_in(self.test_service_name, body["services"][self.test_service_type])
            utils.check_val_equal(len(body["services"][self.test_service_type]), 1,
                                  msg="Only unique specific service with immediate user permission should be listed.")
            service = body["services"][self.test_service_type][self.test_service_name]  # type: JSON
            utils.check_all_equal(service["permission_names"], expected_usr_svc_perms, any_order=True,
                                  msg="Only single immediate permission applied on service for user should be listed.")
            utils.check_val_not_in("resources", service)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_SERVICES
    def test_GetUserServices_ForbiddenOther(self):
        """
        Validate that non-admin user cannot view another user's services.

        .. seealso::
            - :meth:`Interface_MagpieAPI_UsersAuth.test_GetUserServices_AllowedItself`
        """
        other_user = self.test_user_name + "-other"
        self.extra_user_names.add(other_user)
        utils.TestSetup.delete_TestUser(self, override_user_name=other_user)
        utils.TestSetup.create_TestUser(self, override_user_name=other_user)
        self.login_test_user()

        path = "/users/{}/services".format(other_user)
        resp = utils.test_request(self, "GET", path, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 403)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    def test_GetUserResources_AllowedItself(self):
        """
        Validate that non-admin user can view resources it has access to when referenced to explicitly in path variable
        instead of via logged user keyword.

        .. seealso::
            - :meth:`Interface_MagpieAPI_UsersAuth.test_GetUserResources_ForbiddenOther`
            - :meth:`Interface_MagpieAPI_UsersAuth.test_GetUserResources_OnlyServicesWithPermissions`
        """
        body = utils.TestSetup.create_TestServiceResource(self)
        body = utils.TestSetup.create_TestUserResourcePermission(self, resource_info=body)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body, full_detail=True)
        first_perm, child_res_id = info["permission_names"][0], info["resource_id"]
        child_perm = PermissionSet(first_perm, access=Access.ALLOW, scope=Scope.RECURSIVE).implicit_permission
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=child_res_id)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        first_perm, leaf_res_id = info["permission_names"][0], info["resource_id"]
        leaf_perm = PermissionSet(first_perm, access=Access.ALLOW, scope=Scope.RECURSIVE).implicit_permission
        utils.TestSetup.create_TestUserResourcePermission(self, resource_info=info)
        self.login_test_user()
        expect_child_perms = utils.TestSetup.get_PermissionNames(self, child_perm)
        expect_leaf_perms = utils.TestSetup.get_PermissionNames(self, leaf_perm)

        svc_types = utils.get_service_types_for_version(self.version)
        for user_path in [self.test_user_name, get_constant("MAGPIE_LOGGED_USER")]:
            path = "/users/{}/resources".format(user_path)
            resp = utils.test_request(self, "GET", path, headers=self.test_headers, cookies=self.test_cookies)
            body = utils.check_response_basic_info(resp)
            utils.check_val_is_in("resources", body)
            utils.check_val_equal(len(body["resources"]), len(svc_types))   # all service types always returned
            svc_of_type = body["resources"][self.test_service_type]         # service-level resources
            utils.check_val_is_in(self.test_service_name, svc_of_type)
            service = svc_of_type[self.test_service_name]  # type: JSON
            utils.check_val_equal(len(service["permission_names"]), 0)
            utils.check_val_is_in(str(child_res_id), service["resources"])  # first level resources
            child_res = service["resources"][str(child_res_id)]  # type: JSON
            utils.check_val_equal(len(child_res["permission_names"]), len(expect_child_perms))
            utils.check_all_equal(child_res["permission_names"], expect_child_perms, any_order=True,
                                  msg="Only single direct user permission applied on resource should be listed.")
            utils.check_val_is_in(str(leaf_res_id), child_res["children"])  # sub-level resources
            leaf_res = child_res["children"][str(leaf_res_id)]  # type: JSON
            utils.check_all_equal(leaf_res["permission_names"], expect_leaf_perms, any_order=True,
                                  msg="Only single direct user permission applied on resource should be listed.")

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    def test_GetUserResources_ForbiddenOther(self):
        """
        Validate that non-admin user cannot view another user's resources.

        .. seealso::
            - :meth:`Interface_MagpieAPI_UsersAuth.test_GetUserResources_AllowedItself`
        """
        other_user = self.test_user_name + "-other"
        self.extra_user_names.add(other_user)
        utils.TestSetup.delete_TestUser(self, override_user_name=other_user)
        utils.TestSetup.create_TestUser(self, override_user_name=other_user)
        self.login_test_user()

        path = "/users/{}/resources".format(other_user)
        resp = utils.test_request(self, "GET", path, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 403)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    def test_GetUserResources_FilteredIgnoredForNonAdmin(self):
        """
        Validate that non-admin user cannot obtain non-filtered resources view.

        .. seealso::
            Use cases for admin-user views covered in:
              - :meth:`Interface_MagpieAPI_AdminAuth.Interface_MagpieAPI_AdminAuth`
              - :meth:`Interface_MagpieAPI_AdminAuth.test_GetUserResources_OnlyUserAndInheritedGroupPermissions`
            Returned values evaluated in:
              - :meth:`Interface_MagpieAPI_UsersAuth.test_GetUserResources_OnlyServicesWithPermissions`
        """
        utils.warn_version(self, "filtered user resources view", "2.0.0", skip=True)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        utils.TestSetup.create_TestUserResourcePermission(self, resource_info=info)
        self.login_test_user()

        path = "/users/{}/resources?filtered=false".format(self.test_user_name)  # filtered=false should be ignored
        resp = utils.test_request(self, "GET", path, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        body = utils.check_response_basic_info(resp)
        svc_types = utils.get_service_types_for_version(self.version)
        utils.check_all_equal(svc_types, list(body["resources"]), any_order=True)
        for svc_type in svc_types:
            services = body["resources"][svc_type]
            # only validate expected service-resources are returned and not others
            # full permissions check done in other test cases
            if svc_type != self.test_service_type:
                utils.check_val_equal(services, {})
            else:
                utils.check_val_equal(list(services), [self.test_service_name])

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    def test_GetUserResources_OnlyServicesWithPermissions(self):
        """
        Validate that non-admin user execution the request gets filtered view of listed resources.

        .. versionadded:: 2.0
            Prior to this version, all services-specialized resources and every children resource would be recursively
            listed from this response, with empty permissions if none applied to user or inherited group permissions
            (accordingly to request queries).

            Starting with this version, service-resources that do no have any permission (either directly on service
            or at any level of any children resource, and still considering applicable user/group inheritance as per
            the request demands it), are completely removed from the response, if logged user executing the request
            does not have administrative level access.

            Verify that proper resources are returned in both only direct user and group inherited permissions cases.
        """
        utils.warn_version(self, "filter resource services with user/group permissions", "2.0.0", skip=True)
        svc_name_template = "{}_other-svc{{}}-resources-only-perms".format(self.test_service_name)

        # clean up edge case where previous execution failed, our test services could still exist
        # in this situation, they would be incorrectly detected as public services to be ignored!
        for i in range(3):
            utils.TestSetup.delete_TestService(self, override_service_name=svc_name_template.format(i))
        # get extra information
        path = "/groups/{}/resources".format(get_constant("MAGPIE_ANONYMOUS_GROUP"))
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        ignore_public_svc = set(body["resources"][self.test_service_type])

        # setup test data
        #   test-svc    [user perm]
        #   svc1        <none>
        #     res1      [user perm]
        #       res2    [group perm]
        #   svc2        <none>
        #     res3      [group perm]
        svc0_name = svc_name_template.format(0)
        utils.TestSetup.delete_TestService(self, override_service_name=svc0_name)
        body = utils.TestSetup.create_TestService(self, override_service_name=svc0_name)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        body = utils.TestSetup.create_TestUserResourcePermission(self, resource_info=info)
        svc0_perm = body["permission_name"]
        svc1_name = svc_name_template.format(1)
        utils.TestSetup.delete_TestService(self, override_service_name=svc1_name)
        body = utils.TestSetup.create_TestServiceResource(self, override_service_name=svc1_name)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res1_id = info["resource_id"]
        body = utils.TestSetup.create_TestUserResourcePermission(self, resource_info=info)
        res1_perm = body["permission_name"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=res1_id)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res2_id = info["resource_id"]
        body = utils.TestSetup.create_TestGroupResourcePermission(self, resource_info=info)
        res2_perm = body["permission_name"]
        svc2_name = svc_name_template.format(2)
        utils.TestSetup.delete_TestService(self, override_service_name=svc2_name)
        body = utils.TestSetup.create_TestServiceResource(self, override_service_name=svc2_name)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res3_id = info["resource_id"]
        body = utils.TestSetup.create_TestGroupResourcePermission(self, resource_info=info)
        res3_perm = body["permission_name"]
        self.login_test_user()

        expect_svc0_perms = utils.TestSetup.get_PermissionNames(self, svc0_perm)
        expect_res1_perms = utils.TestSetup.get_PermissionNames(self, res1_perm)
        expect_res2_perms = utils.TestSetup.get_PermissionNames(self, res2_perm)
        expect_res3_perms = utils.TestSetup.get_PermissionNames(self, res3_perm)

        # run test
        for query in ["", "?inherited=true"]:
            path = "/users/{}/resources{}".format(self.test_user_name, query)
            resp = utils.test_request(self, "GET", path, headers=self.test_headers, cookies=self.test_cookies)
            body = utils.check_response_basic_info(resp)
            utils.check_val_is_in("resources", body)
            svc_types = utils.get_service_types_for_version(self.version)
            utils.check_all_equal(list(body["resources"]), svc_types, any_order=True)
            for svc_type in svc_types:  # type: JSON
                services = body["resources"][svc_type]  # type: JSON
                if svc_type == self.test_service_type:
                    expected_services = [svc0_name, svc1_name]
                    actual_services = set(services)
                    if query:
                        actual_services = actual_services - ignore_public_svc  # ignore inherited public group services
                        expected_services.append(svc2_name)  # but test-group-only resource permission make this listed
                    utils.check_all_equal(actual_services, expected_services, any_order=True)
                    svc0 = services[svc0_name]
                    utils.check_all_equal(svc0["permission_names"], expect_svc0_perms, any_order=True)
                    utils.check_val_equal(svc0["resources"], {})
                    svc1 = services[svc1_name]  # type: JSON
                    utils.check_all_equal(svc1["permission_names"], [])
                    utils.check_val_is_in(str(res1_id), svc1["resources"])
                    res1 = svc1["resources"][str(res1_id)]  # type: JSON
                    utils.check_all_equal(res1["permission_names"], expect_res1_perms, any_order=True)
                    if not query:
                        utils.check_val_not_in(str(res2_id), res1["children"])  # group-permission, not listed here
                    else:
                        utils.check_val_is_in(str(res2_id), res1["children"])  # but is listed when inherited here
                        res2 = res1["children"][str(res2_id)]  # type: JSON
                        utils.check_all_equal(res2["permission_names"], expect_res2_perms, any_order=True)
                        svc2 = services[svc2_name]  # type: JSON
                        utils.check_all_equal(svc2["permission_names"], [])  # no permission immediately on service
                        res3 = svc2["resources"][str(res3_id)]  # type: JSON
                        utils.check_all_equal(res3["permission_names"], expect_res3_perms, any_order=True)
                # note:
                #   if not testing the test-service-type, only evaluate expected empty resources when not inheriting
                #   from public group because that makes it much harder if some public permissions did already exist
                elif svc_type != self.test_service_type and not query:
                    msg = utils.json_msg(services, msg="Other service-resources without permissions must not be shown.")
                    utils.check_val_equal(len(body["resources"][svc_type]), 0, msg=msg)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    def test_GetUserResourcesPermissions_AllowedItself(self):
        """
        Validate that non-admin user can view its own permissions when referenced to explicitly in path variable instead
        of via logged user keyword.

        .. seealso::
            - :meth:`Interface_MagpieAPI_AdminAuth.test_GetLoggedUserResourcesPermissions`
            - :meth:`Interface_MagpieAPI_UsersAuth.test_GetUserResourcesPermissions_ForbiddenOther`
        """
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.create_TestUserResourcePermission(self, resource_info=body)
        res_id, res_perm = info["resource_id"], info["permission_name"]
        self.login_test_user()
        expected_perms = utils.TestSetup.get_PermissionNames(self, res_perm)

        for path_user in [self.test_user_name, get_constant("MAGPIE_LOGGED_USER")]:
            path = "/users/{}/resources/{}/permissions".format(path_user, res_id)
            resp = utils.test_request(self, "GET", path, headers=self.test_headers, cookies=self.test_cookies)
            body = utils.check_response_basic_info(resp)
            utils.check_val_is_in("permission_names", body)
            utils.check_all_equal(body["permission_names"], expected_perms, any_order=True,
                                  msg="Only single direct resource permission should be listed.")

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    def test_GetUserResourcesPermissions_ForbiddenOther(self):
        """
        Validate that non-admin user cannot view another user's permissions.

        .. seealso::
            - :meth:`Interface_MagpieAPI_UsersAuth.test_GetUserResourcesPermissions_AllowedItself`
        """
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        other_user = self.test_user_name + "-other"
        self.extra_user_names.add(other_user)
        utils.TestSetup.delete_TestUser(self, override_user_name=other_user)
        utils.TestSetup.create_TestUser(self, override_user_name=other_user)
        self.login_test_user()

        path = "/users/{}/resources/{}/permissions".format(other_user, info["resource_id"])
        resp = utils.test_request(self, "GET", path, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 403)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_REGISTRATION
    def test_RegisterDiscoverableGroup(self):
        """
        Non-admin logged user is allowed to update is membership to register to a discoverable group by itself.
        """
        utils.TestSetup.delete_TestGroup(self)
        utils.TestSetup.create_TestGroup(self, override_discoverable=True)
        self.login_test_user()

        path = "/register/groups/{}".format(self.test_group_name)
        resp = utils.test_request(self, "POST", path, data={}, headers=self.test_headers, cookies=self.test_cookies)
        body = utils.check_response_basic_info(resp, 201, expected_method="POST")
        utils.check_val_is_in("group_name", body)
        utils.check_val_is_in("user_name", body)
        utils.check_val_is_in(body["group_name"], self.test_group_name)
        utils.check_val_is_in(body["user_name"], self.test_user_name)

        # validate as admin that user was registered
        utils.check_or_try_logout_user(self)
        utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        utils.TestSetup.check_UserGroupMembership(self, member=True,
                                                  override_headers=self.json_headers, override_cookies=self.cookies)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_REGISTRATION
    def test_UnregisterDiscoverableGroup(self):
        """
        Non-admin logged user is allowed to revoke its membership to leave a discoverable group by itself.
        """
        utils.TestSetup.delete_TestGroup(self)
        utils.TestSetup.create_TestGroup(self, override_discoverable=True)
        utils.TestSetup.assign_TestUserGroup(self)
        self.login_test_user()

        path = "/register/groups/{}".format(self.test_group_name)
        resp = utils.test_request(self, "DELETE", path, data={}, headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 200, expected_method="DELETE")

        # validate as admin that user was unregistered
        utils.check_or_try_logout_user(self)
        utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        utils.TestSetup.check_UserGroupMembership(self, member=False,
                                                  override_headers=self.json_headers, override_cookies=self.cookies)

    @runner.MAGPIE_TEST_GROUPS
    def test_ViewDiscoverableGroup(self):
        """
        Non-admin logged user can view discoverable group information.

        Validate that critical details such as user names of members are not displayed.
        """
        data = {"discoverable": True, "description": "Test Group", "group_name": self.test_group_name}
        utils.TestSetup.delete_TestGroup(self)
        utils.TestSetup.create_TestGroup(self, override_data=data)
        self.login_test_user()

        path = "/register/groups/{}".format(self.test_group_name)
        resp = utils.test_request(self, "GET", path, headers=self.test_headers, cookies=self.test_cookies)
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_is_in("group", body)
        utils.check_val_is_in("group_name", body["group"])
        utils.check_val_is_in("description", body["group"])
        utils.check_val_equal(body["group"]["group_name"], self.test_group_name)
        utils.check_val_equal(body["group"]["description"], "Test Group")
        utils.check_val_not_in("group_id", body["group"])
        utils.check_val_not_in("discoverable", body["group"])
        utils.check_val_not_in("member_count", body["group"])
        utils.check_val_not_in("user_names", body["group"])

    @runner.MAGPIE_TEST_GROUPS
    def test_ListDiscoverableGroups_Filtered(self):
        """
        Non-admin logged user can view only available discoverable group names.
        """
        # setup some discoverable groups, but ignore others that *could* exist depending on the reference database
        # test user should have pre-assigned membership to non-discoverable test group (from setUp)
        # but that group must not be returned in the list of discoverable groups
        discover_before = set(utils.TestSetup.get_RegisteredGroupsList(self, only_discoverable=True))
        discover_groups = {self.test_group_name + "-1", self.test_group_name + "-2", self.test_group_name + "-3"}
        self.extra_group_names.update(discover_groups)
        for grp in discover_groups:
            utils.TestSetup.delete_TestGroup(self, override_group_name=grp)  # in case previous test run failed/stopped
            utils.TestSetup.create_TestGroup(self, override_data={"discoverable": True, "group_name": grp})
            discover_before = discover_before - {grp}
        self.login_test_user()

        # test that only just added discoverable groups are visible (ignore pre-existing discoverable groups if any)
        resp = utils.test_request(self, "GET", "/register/groups", headers=self.test_headers, cookies=self.test_cookies)
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_is_in("group_names", body)
        returned_groups = set(body["group_names"]) - discover_before
        utils.check_all_equal(discover_groups, returned_groups, any_order=True,
                              msg="Only discoverable groups should be listed for non-admin user, no more, no less.")
        # validate that anonymous doesn't come up in this list even though test user is a member of it
        # we do not even need to consider pre-existing discoverable groups as anonymous shouldn't be one
        utils.check_val_not_in(get_constant("MAGPIE_ANONYMOUS_GROUP"), body["group_names"])

    @runner.MAGPIE_TEST_GROUPS
    def test_DeleteDiscoverableGroup_Forbidden(self):
        """
        Non-admin logged user cannot delete a group although it is discoverable.
        """
        utils.TestSetup.delete_TestGroup(self)  # remove auto-created by setup
        utils.TestSetup.create_TestGroup(self, override_discoverable=True)
        self.login_test_user()

        path = "/register/groups/{}".format(self.test_group_name)
        resp = utils.test_request(self, "GET", path, headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 200)
        # test non-admin user cannot delete group
        path = "/groups/{}".format(self.test_group_name)
        resp = utils.test_request(self, "DELETE", path, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 403, expected_method="DELETE")
        # validate with admin access that group still exists
        utils.check_or_try_logout_user(self)
        utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        resp = utils.test_request(self, "GET", path, cookies=self.cookies, headers=self.headers)
        utils.check_response_basic_info(resp, 200)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkNodes_NameOnly(self):
        """
        Test user can view network node names.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View network node names", "5.0.0", skip=True)

        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_name="test123")
        headers, cookies = self.login_test_user()
        resp = utils.test_request(self, "GET", "/network/nodes", cookies=cookies, headers=headers)

        utils.check_response_basic_info(resp)
        json_body = utils.get_json_body(resp)
        node_info = json_body.get("nodes", [{}])[0]
        utils.check_val_equal(node_info, {"name": "test123"})

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkNodeToken(self):
        """
        Test can get a token from another node in the network for the current user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Get token from another node", "5.0.0", skip=True)

        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        node_server = utils.TestSetup.remote_node(self)
        token = str(uuid.uuid4())
        path = urlparse(self.test_node_token_url).path
        node_server.expect_request(path, method="POST").respond_with_json({"token": token})
        headers, cookies = self.login_test_user()
        resp = utils.test_request(self, "GET", "/network/nodes/{}/token".format(self.test_node_name),
                                  cookies=cookies, headers=headers)
        utils.check_response_basic_info(resp)
        json_body = utils.get_json_body(resp)
        utils.check_val_equal(json_body.get("token"), token)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_DeleteNetworkNodeToken(self):
        """
        Test can delete a token from another node in the network for the current user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete token on another node", "5.0.0", skip=True)

        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        node_server = utils.TestSetup.remote_node(self)
        path = urlparse(self.test_node_token_url).path
        node_server.expect_request(path, method="DELETE").respond_with_json({})
        headers, cookies = self.login_test_user()
        resp = utils.test_request(self, "DELETE", "/network/nodes/{}/token".format(self.test_node_name),
                                  cookies=cookies, headers=headers)
        utils.check_response_basic_info(resp, expected_method="DELETE")

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkLink(self):
        """
        Test can create a NetworkRemoteUser associated with another node for the current user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Link current user with a user on another node", "5.0.0", skip=True)

        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        claims = {"user_name": "test123", "requesting_user_name": self.test_user_name}
        headers, cookies = self.login_test_user()
        with utils.TestSetup.valid_jwt(self, override_jwt_claims=claims) as token:
            resp = utils.test_request(self, "GET", "/network/link?token={}".format(token), cookies=cookies,
                                      headers=headers)
            utils.check_response_basic_info(resp)

        resp = utils.test_request(self, "GET",
                                  "/network/nodes/{}/remote_users/test123".format(self.test_node_name),
                                  cookies=self.cookies, headers=self.headers)
        utils.check_response_basic_info(resp)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkLink_DifferentUser(self):
        """
        Test cannot create a NetworkRemoteUser associated with another node for a user other than the current user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Link current user with a user on another node", "5.0.0", skip=True)

        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        claims = {"user_name": "test123", "requesting_user_name": "some_other_user"}
        headers, cookies = self.login_test_user()
        with utils.TestSetup.valid_jwt(self, override_jwt_claims=claims) as token:
            resp = utils.test_request(self, "GET", "/network/link?token={}".format(token), cookies=cookies,
                                      headers=headers, expect_errors=True)
            utils.check_response_basic_info(resp, expected_code=403)

        resp = utils.test_request(self, "GET",
                                  "/network/nodes/{}/remote_users/test123".format(self.test_node_name),
                                  cookies=self.cookies, headers=self.headers, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=404)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkLink_MissingClaim_user_name(self):
        """
        Test cannot create a NetworkRemoteUser associated with another node if the user_name claim is missing.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Link current user with a user on another node", "5.0.0", skip=True)

        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        claims = {"requesting_user_name": self.test_user_name}
        headers, cookies = self.login_test_user()
        with utils.TestSetup.valid_jwt(self, override_jwt_claims=claims) as token:
            resp = utils.test_request(self, "GET", "/network/link?token={}".format(token), cookies=cookies,
                                      headers=headers, expect_errors=True)
            utils.check_response_basic_info(resp, expected_code=400)

        resp = utils.test_request(self, "GET",
                                  "/network/nodes/{}/remote_users/test123".format(self.test_node_name),
                                  cookies=self.cookies, headers=self.headers, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=404)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkLink_MissingClaim_requesting_user_name(self):
        """
        Test cannot create a NetworkRemoteUser associated with another node if the requesting_user_name claim is
        missing.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Link current user with a user on another node", "5.0.0", skip=True)

        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        claims = {"user_name": "test123"}
        headers, cookies = self.login_test_user()
        with utils.TestSetup.valid_jwt(self, override_jwt_claims=claims) as token:
            resp = utils.test_request(self, "GET", "/network/link?token={}".format(token), cookies=cookies,
                                      headers=headers, expect_errors=True)
            utils.check_response_basic_info(resp, expected_code=400)

        resp = utils.test_request(self, "GET",
                                  "/network/nodes/{}/remote_users/test123".format(self.test_node_name),
                                  cookies=self.cookies, headers=self.headers, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=404)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkLink_InvalidIssuer(self):
        """
        Test cannot create a NetworkRemoteUser associated with another node if the issuer claim is for a different node.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Link current user with a user on another node", "5.0.0", skip=True)

        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_name="some_other_name")
        claims = {"user_name": "test123", "requesting_user_name": "some_other_user"}
        headers, cookies = self.login_test_user()
        with utils.TestSetup.valid_jwt(self, override_jwt_claims=claims) as token:
            resp = utils.test_request(self, "GET", "/network/link?token={}".format(token), cookies=cookies,
                                      headers=headers, expect_errors=True)
            utils.check_response_basic_info(resp, expected_code=404)

        resp = utils.test_request(self, "GET",
                                  "/network/nodes/{}/remote_users/test123".format(self.test_node_name),
                                  cookies=self.cookies, headers=self.headers, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=404)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkLink(self):
        """
        Test redirect to authorization url of the requested node with an appropriate request token.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Request a link with a remote node for the current user", "5.0.0", skip=True)

        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        headers, cookies = self.login_test_user()
        resp = utils.test_request(self, "POST", "/network/nodes/{}/link".format(self.test_node_name), cookies=cookies,
                                  headers=headers, expect_errors=True, allow_redirects=False)
        utils.check_response_basic_info(resp, expected_method="POST", expected_code=302)
        redirect_uri = resp.headers.get("Location")
        utils.check_val_true(bool(redirect_uri))

        parsed_url = urlparse(redirect_uri)
        utils.check_val_equal(parsed_url.hostname, self.test_node_host)
        utils.check_val_equal(parsed_url.port, self.test_node_port)
        utils.check_val_equal(parsed_url.path, "/ui/network/authorize")

        query = parse_qs(parsed_url.query)
        utils.check_val_equal(query.get("response_type", [None])[0], "id_token")
        utils.check_val_is_in(urlparse(query.get("redirect_uri", [None])[0]).path,
                              ["/network/link", "/magpie/network/link"])

        token = query.get("token", [None])[0]
        utils.check_val_true(bool(token))

        jwt_claims = jwt.decode(token, options={"verify_signature": False})
        jwt_claims.pop("exp")
        utils.check_val_equal(jwt_claims,
                              {"user_name": self.test_user_name,
                               "iss": get_constant("MAGPIE_NETWORK_INSTANCE_NAME"),
                               "aud": self.test_node_name})

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkLink_DifferentNode(self):
        """
        Test redirect to authorization url of the requested node if the node doesn't exist.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Request a link with a remote node for the current user", "5.0.0", skip=True)

        utils.TestSetup.create_TestUser(self, override_exist=True)
        headers, cookies = self.login_test_user()
        resp = utils.test_request(self, "POST", "/network/nodes/{}/link".format(self.test_node_name), cookies=cookies,
                                  headers=headers, expect_errors=True, allow_redirects=False)
        utils.check_response_basic_info(resp, expected_method="POST", expected_code=404)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkRemoteUser(self):
        """
        Test get remote user information for currently logged-in user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Get remote user information", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)

        headers, cookies = self.login_test_user()
        resp = utils.test_request(self, "GET",
                                  "/network/nodes/{}/remote_users/{}".format(self.test_node_name,
                                                                             self.test_remote_user_name),
                                  cookies=cookies,
                                  headers=headers)
        json_body = utils.check_response_basic_info(resp)
        expected = {"user_name": self.test_user_name,
                    "remote_user_name": self.test_remote_user_name,
                    "node_name": self.test_node_name}
        actual = {k: v for k, v in json_body.items() if k in expected}
        utils.check_val_equal(actual, expected)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkRemoteUser_DifferentUser(self):
        """
        Test cannot get remote user information for a user other than the currently logged-in user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Get remote user information", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True, override_user_name="test123",
                                        override_password=self.test_user_name, override_email="test123@example.com")
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True, override_user_name="test123")

        headers, cookies = self.login_test_user()
        resp = utils.test_request(self, "GET",
                                  "/network/nodes/{}/remote_users/{}".format(self.test_node_name,
                                                                             self.test_remote_user_name),
                                  cookies=cookies,
                                  headers=headers,
                                  expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=403)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_DeleteNetworkRemoteUser(self):
        """
        Test delete a remote user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete remote user", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)

        headers, cookies = self.login_test_user()
        utils.TestSetup.delete_TestNetworkRemoteUser(self, override_cookies=cookies, override_headers=headers)
        resp = utils.test_request(self, "GET",
                                  "/network/nodes/{}/remote_users/{}".format(self.test_node_name,
                                                                             self.test_remote_user_name),
                                  cookies=self.cookies,
                                  headers=self.headers,
                                  expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=404)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkRemoteUsersCurrent(self):
        """
        Test get all remote user information for currently logged-in user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Get remote user information", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)

        headers, cookies = self.login_test_user()
        resp = utils.test_request(self, "GET",
                                  "/network/remote_users/current",
                                  cookies=cookies,
                                  headers=headers)
        json_body = utils.check_response_basic_info(resp)
        expected = [{"user_name": self.test_user_name,
                     "remote_user_name": self.test_remote_user_name,
                     "node_name": self.test_node_name}]
        utils.check_val_equal(json_body.get("remote_users"), expected)


@runner.MAGPIE_TEST_API
@six.add_metaclass(ABCMeta)
class Interface_MagpieAPI_AdminAuth(AdminTestCase, BaseTestCase):
    # pylint: disable=C0103,invalid-name
    """
    Interface class for unittests of Magpie API. Test any operation that require at least 'administrator' group
    AuthN/AuthZ.

    Derived classes must implement :meth:`setUpClass` accordingly to generate the Magpie test application.
    """

    @classmethod
    def setUpClass(cls):
        raise NotImplementedError

    @classmethod
    def setup_test_values(cls):
        provider_file = os.path.join(MAGPIE_ROOT, "config", "providers.cfg")
        with open(provider_file, mode="r", encoding="utf-8") as providers_fd:
            services_cfg = yaml.safe_load(providers_fd)
        provider_services_info = services_cfg["providers"]
        # filter impossible providers from possible previous version of remote server
        possible_service_types = utils.get_service_types_for_version(cls.version)
        cls.test_services_info = {}
        for svc_name in provider_services_info:
            if provider_services_info[svc_name]["type"] in possible_service_types:
                cls.test_services_info[svc_name] = provider_services_info[svc_name]

        cls.test_service_name = "magpie-unittest-service-api"
        cls.test_service_type = ServiceAPI.service_type
        cls.test_service_perm = SERVICE_TYPE_DICT[cls.test_service_type].permissions[0].value
        utils.TestSetup.delete_TestService(cls)
        utils.TestSetup.create_TestService(cls)

        cls.test_resource_name = "magpie-unittest-resource"
        test_service_res_perm_dict = SERVICE_TYPE_DICT[cls.test_service_type].resource_types_permissions
        test_service_resource_types = list(test_service_res_perm_dict.keys())
        utils.check_val_not_equal(len(test_service_resource_types), 0,
                                  msg="test service must allow at least 1 sub-resource for test execution")
        cls.test_resource_class = test_service_resource_types[0]
        cls.test_resource_type = cls.test_resource_class.resource_type_name
        cls.test_service_resource_perms = test_service_res_perm_dict[cls.test_resource_class]
        utils.check_val_not_equal(len(cls.test_service_resource_perms), 0,
                                  msg="test service must allow at least 1 sub-permission for test execution")
        cls.test_resource_perm_type = cls.test_service_resource_perms[0]
        cls.test_resource_perm_name = cls.test_resource_perm_type.value

        cls.test_group_name = "magpie-unittest-dummy-group"
        cls.test_user_name = "magpie-unittest-toto"
        cls.setup_network_attrs()

    @runner.MAGPIE_TEST_STATUS
    def test_unauthorized_forbidden_responses(self):
        """
        Verify that unauthorized (401) and forbidden (403) are properly returned for corresponding operations.

        Both variations use the same forbidden view.
        """
        utils.warn_version(self, "check for response (401/403) statuses", "0.9.1", skip=True)

        # call a route that is admin-only
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        utils.check_or_try_logout_user(self)
        resp = utils.test_request(self, "GET", "/services", headers=self.json_headers, expect_errors=True)
        body = utils.check_response_basic_info(resp, 401, expected_method="GET")
        utils.check_val_equal(body["code"], 401)

        # when logged in as non-admin to get 403
        headers, cookies = utils.check_or_try_login_user(self,
                                                         username=self.test_user_name,
                                                         password=self.test_user_name)
        resp = utils.test_request(self, "GET", "/services", expect_errors=True,
                                  headers=headers, cookies=cookies)
        body = utils.check_response_basic_info(resp, 403, expected_method="GET")
        utils.check_val_equal(body["code"], 403)

    @runner.MAGPIE_TEST_LOGIN
    def test_GetSession_Administrator(self):
        resp = utils.test_request(self, "GET", "/session", headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["authenticated"], True)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_is_in("user", body)
        utils.check_val_equal(info["user_name"], self.usr)
        utils.check_val_is_in(get_constant("MAGPIE_ADMIN_GROUP"), info["group_names"])
        utils.check_val_type(info["group_names"], list)
        utils.check_val_is_in("email", info)

    @runner.MAGPIE_TEST_USERS
    def test_GetUsers(self):
        resp = utils.test_request(self, "GET", "/users", headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("user_names", body)
        utils.check_val_type(body["user_names"], list)
        utils.check_val_equal(len(body["user_names"]) > 1, True)     # should have more than only 'anonymous'
        utils.check_val_is_in("anonymous", body["user_names"])       # anonymous always in users
        utils.check_val_is_in(self.usr, body["user_names"])          # current test user in users

    @runner.MAGPIE_TEST_USERS
    def test_GetUsers_FilteredByStatus(self):
        utils.warn_version(self, "users names filtered by statuses", "3.9.0", skip=True)

        resp = utils.test_request(self, "GET", "/users", headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        all_users = body["user_names"]  # users to ignore (could have any status)

        test_users_template = "invalid-user-status-{}-{}"
        utils.TestSetup.create_TestGroup(self)
        test_bad_users = []
        test_good_users = []
        # cleanup in case of failed previous test run
        for i in range(3):
            user = test_users_template.format("bad", i)
            utils.TestSetup.delete_TestUser(self, override_user_name=user)
            user = test_users_template.format("good", i)
            utils.TestSetup.delete_TestUser(self, override_user_name=user)
        # create test users with statuses
        for i in range(3):
            user = test_users_template.format("bad", i)
            utils.TestSetup.create_TestUser(self, override_user_name=user)
            webhook_update_error_status(user)  # simulate a webhook failure that sets the bad status to user
            test_bad_users.append(user)
        for i in range(3):
            user = test_users_template.format("good", i)
            utils.TestSetup.create_TestUser(self, override_user_name=user)
            test_good_users.append(user)

        # test response results
        test_cases = [
            (test_good_users, UserStatuses.OK.value),
            (test_bad_users, UserStatuses.WebhookError.value)
        ]
        for user_list, user_status in test_cases:
            query = {"status": user_status}
            resp = utils.test_request(self, "GET", "/users", params=query,
                                      headers=self.json_headers, cookies=self.cookies)
            body = utils.check_response_basic_info(resp, 200, expected_method="GET")
            utils.check_val_is_in("user_names", body)
            utils.check_val_type(body["user_names"], list)
            only_test_users = set(body["user_names"]) - set(all_users)
            utils.check_all_equal(only_test_users, user_list, any_order=True)

    @runner.MAGPIE_TEST_USERS
    def test_GetUsers_WithDetail(self):
        utils.warn_version(self, "users listing with more details", "3.11.0", skip=True)

        # cleanup any possible user that is marked as invalid
        invalid_user = "invalid-user-status"
        utils.TestSetup.delete_TestUser(self, override_user_name=invalid_user)
        query = {"status": UserStatuses.WebhookError.value}
        resp = utils.test_request(self, "GET", "/users", params=query, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        for user in body["user_names"]:
            utils.TestSetup.delete_TestUser(self, override_user_name=user)

        query = {"detail": "true"}
        resp = utils.test_request(self, "GET", "/users", params=query, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_not_in("user_names", body)
        utils.check_val_is_in("users", body)
        utils.check_val_type(body["users"], list)

        all_valid_users = []
        for usr in body["users"]:  # type: JSON
            utils.check_val_is_in("user_name", usr)
            utils.check_val_is_in("email", usr)
            utils.check_val_is_in("status", usr)
            all_valid_users.append(usr["user_name"])

        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self, override_user_name=invalid_user)
        webhook_update_error_status(invalid_user)  # simulate a webhook failure that sets the bad status to user

        query = {"detail": "true", "status": UserStatuses.OK.value}
        resp = utils.test_request(self, "GET", "/users", params=query, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")

        utils.check_val_equal(len(body["users"]), len(all_valid_users),
                              msg="User detail query combined with status should still work.")
        utils.check_val_not_in(invalid_user, [usr["user_name"] for usr in body["users"]])

        query = {"detail": "true"}
        resp = utils.test_request(self, "GET", "/users", params=query, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(len(body["users"]), len(all_valid_users) + 1)
        for usr in body["users"]:
            if usr["user_name"] == invalid_user:
                status = UserStatuses.WebhookError
            else:
                status = UserStatuses.OK
            utils.check_val_equal(usr["status"], self.get_user_status_value(status))

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_DEFAULTS
    def test_ValidateDefaultUsers(self):
        resp = utils.test_request(self, "GET", "/users", headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        users = body["user_names"]
        utils.check_val_is_in(get_constant("MAGPIE_ANONYMOUS_USER"), users)
        utils.check_val_is_in(get_constant("MAGPIE_ADMIN_USER"), users)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    def test_GetLoggedUser(self):
        logged_user = get_constant("MAGPIE_LOGGED_USER")
        path = "/users/{}".format(logged_user)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_equal(info["user_name"], self.usr)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    def test_GetLoggedUserResourcesPermissions(self):
        """
        Check visible permissions of logged user.

        .. seealso::
            - :meth:`Interface_MagpieAPI_AdminAuth.test_GetLoggedUserResourcesPermissions_Queries`
            - :meth:`Interface_MagpieAPI_UsersAuth.test_GetUserResourcesPermissions_AllowedItself`
            - :meth:`Interface_MagpieAPI_UsersAuth.test_GetUserResourcesPermissions_ForbiddenOther`
        """
        utils.TestSetup.create_TestService(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        res_id = body["resource"]["resource_id"]
        utils.TestSetup.check_GetUserResourcePermissions(self, get_constant("MAGPIE_LOGGED_USER"), res_id)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_GetLoggedUserResourcesPermissions_Queries(self):
        """
        Validate returned logged user permissions with different query parameter modifiers.

        .. note::
            With later versions, effective permissions are evaluated by
            :meth:`test_GetUserResourcePermissions_EffectiveResolution` instead of within this test as rules require
            more advanced validations and conditions with the addition of :class:`Access` and :class:`Scope` concepts.

        .. seealso::
            - :meth:`Interface_MagpieAPI_AdminAuth.test_GetLoggedUserResourcesPermissions`
            - :meth:`Interface_MagpieAPI_AdminAuth.test_GetUserResourcePermissions_EffectiveResolution`
            - :meth:`Interface_MagpieAPI_UsersAuth.test_GetUserResourcesPermissions_AllowedItself`
            - :meth:`Interface_MagpieAPI_UsersAuth.test_GetUserResourcesPermissions_ForbiddenOther`
        """
        utils.warn_version(self, "permission queries modifiers", "0.7.0", skip=True)

        # setup test resources under service with permissions
        # Service/Resources              | Admin-User | Admin-Group | Anonym-User | Anonym-Group
        # ---------------------------------------------------------------------------------------
        # test-service                   | r          | r-m         |             | r
        #   |- test-resource (parent)    |            | r-m         |             |
        #       |- test-resource (child) |            |             | r-m (<3.22) |
        body = utils.TestSetup.create_TestService(self, override_service_type=ServiceAPI.service_type)
        svc_res_id = body["service"]["resource_id"]
        res_type = Route.resource_type_name
        body = utils.TestSetup.create_TestServiceResource(self, override_resource_type=res_type)
        p_res_id = body["resource"]["resource_id"]  # parent
        child_resource_name = self.test_resource_name + "-child"
        override_data = {
            "resource_name": child_resource_name,
            "resource_type": res_type,
            "parent_id": p_res_id
        }
        body = utils.TestSetup.create_TestServiceResource(self, override_data=override_data)
        c_res_id = body["resource"]["resource_id"]
        usr_anon = get_constant("MAGPIE_ANONYMOUS_USER")
        grp_anon = get_constant("MAGPIE_ANONYMOUS_GROUP")

        perm_recur = Permission.READ.value
        perm_match = "read-match"  # backward compatibility
        data_recur = {"permission_name": perm_recur}
        data_match = {"permission_name": perm_match}
        path = "/users/{usr}/resources/{res}/permissions".format(res=svc_res_id, usr=self.usr)
        utils.test_request(self, "POST", path, data=data_recur, headers=self.json_headers, cookies=self.cookies)
        path = "/groups/{grp}/resources/{res}/permissions".format(res=svc_res_id, grp=self.grp)
        utils.test_request(self, "POST", path, data=data_match, headers=self.json_headers, cookies=self.cookies)
        path = "/groups/{grp}/resources/{res}/permissions".format(res=p_res_id, grp=self.grp)
        utils.test_request(self, "POST", path, data=data_match, headers=self.json_headers, cookies=self.cookies)
        if TestVersion(self.version) < TestVersion("3.22"):
            path = "/groups/{usr}/resources/{res}/permissions".format(res=c_res_id, usr=usr_anon)
            utils.test_request(self, "POST", path, data=data_match, headers=self.json_headers, cookies=self.cookies)
        path = "/groups/{grp}/resources/{res}/permissions".format(res=svc_res_id, grp=grp_anon)
        utils.test_request(self, "POST", path, data=data_recur, headers=self.json_headers, cookies=self.cookies)

        expect_perm_match = utils.TestSetup.get_PermissionNames(self, perm_match)
        expect_perm_recur = utils.TestSetup.get_PermissionNames(self, perm_recur)

        # tests
        q_is = "inherit=true"  # note: 'inherit' is old name, official is 'inherited', but backward supported
        q_e = "effective=true"
        test_effective = TestVersion(self.version) < TestVersion("3.0")
        body = utils.TestSetup.check_GetUserResourcePermissions(self, self.usr, resource_id=c_res_id, query=None)
        utils.check_val_equal(body["permission_names"], [])
        body = utils.TestSetup.check_GetUserResourcePermissions(self, self.usr, resource_id=c_res_id, query=q_is)
        utils.check_val_equal(body["permission_names"], [])
        if test_effective:
            body = utils.TestSetup.check_GetUserResourcePermissions(self, self.usr, resource_id=c_res_id, query=q_e)
            utils.check_all_equal(body["permission_names"], expect_perm_recur, any_order=True)
        body = utils.TestSetup.check_GetUserResourcePermissions(self, self.usr, resource_id=p_res_id, query=None)
        utils.check_val_equal(body["permission_names"], [])
        body = utils.TestSetup.check_GetUserResourcePermissions(self, self.usr, resource_id=p_res_id, query=q_is)
        utils.check_all_equal(body["permission_names"], expect_perm_match, any_order=True)
        if test_effective:
            body = utils.TestSetup.check_GetUserResourcePermissions(self, self.usr, resource_id=p_res_id, query=q_e)
            utils.check_all_equal(body["permission_names"], expect_perm_recur + expect_perm_match, any_order=True)
        body = utils.TestSetup.check_GetUserResourcePermissions(self, self.usr, resource_id=svc_res_id, query=None)
        utils.check_all_equal(body["permission_names"], expect_perm_recur, any_order=True)
        body = utils.TestSetup.check_GetUserResourcePermissions(self, self.usr, resource_id=svc_res_id, query=q_is)
        utils.check_all_equal(body["permission_names"], expect_perm_recur + expect_perm_match, any_order=True)
        if test_effective:
            body = utils.TestSetup.check_GetUserResourcePermissions(self, self.usr, resource_id=svc_res_id, query=q_e)
            utils.check_all_equal(body["permission_names"], expect_perm_recur + expect_perm_match, any_order=True)

        if TestVersion(self.version) >= TestVersion("3.22"):
            usr_anon_perms = []  # no direct perm on anonymous user allowed
        else:
            usr_anon_perms = expect_perm_match
        body = utils.TestSetup.check_GetUserResourcePermissions(self, usr_anon, resource_id=c_res_id, query=None)
        utils.check_all_equal(body["permission_names"], usr_anon_perms, any_order=True)
        body = utils.TestSetup.check_GetUserResourcePermissions(self, usr_anon, resource_id=c_res_id, query=q_is)
        utils.check_all_equal(body["permission_names"], usr_anon_perms, any_order=True)
        if test_effective:
            body = utils.TestSetup.check_GetUserResourcePermissions(self, usr_anon, resource_id=c_res_id, query=q_e)
            utils.check_all_equal(body["permission_names"], expect_perm_recur + usr_anon_perms, any_order=True)
        body = utils.TestSetup.check_GetUserResourcePermissions(self, usr_anon, resource_id=p_res_id, query=None)
        utils.check_val_equal(body["permission_names"], [])
        body = utils.TestSetup.check_GetUserResourcePermissions(self, usr_anon, resource_id=p_res_id, query=q_is)
        utils.check_val_equal(body["permission_names"], [])
        if test_effective:
            body = utils.TestSetup.check_GetUserResourcePermissions(self, usr_anon, resource_id=p_res_id, query=q_e)
            utils.check_all_equal(body["permission_names"], expect_perm_recur, any_order=True)
        body = utils.TestSetup.check_GetUserResourcePermissions(self, usr_anon, resource_id=svc_res_id, query=None)
        utils.check_val_equal(body["permission_names"], [])
        body = utils.TestSetup.check_GetUserResourcePermissions(self, usr_anon, resource_id=svc_res_id, query=q_is)
        utils.check_all_equal(body["permission_names"], expect_perm_recur, any_order=True)
        if test_effective:
            body = utils.TestSetup.check_GetUserResourcePermissions(self, usr_anon, resource_id=svc_res_id, query=q_e)
            utils.check_all_equal(body["permission_names"], expect_perm_recur, any_order=True)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_GetUserResourcesPermissions(self):
        utils.TestSetup.create_TestService(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        utils.TestSetup.check_GetUserResourcePermissions(self, self.usr, body["resource"]["resource_id"])

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_SERVICES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_GetUserResourcesPermissions_ReservedKeyword_AnonymousAllowed(self):
        """
        Make sure that, allow edition is forbidden, getting permissions is allowed for anonymous.

        This operation is allowed since it can be used with inheritance or effective flags to evaluate public access.
        """
        utils.TestSetup.create_TestService(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        anon = get_constant("MAGPIE_ANONYMOUS_USER")
        utils.TestSetup.check_GetUserResourcePermissions(self, anon, body["resource"]["resource_id"])

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_PostUserResourcesPermissions_Created(self):
        resource_name = "post_res_perm_created"
        utils.TestSetup.delete_TestServiceResource(self, override_resource_name=resource_name)
        body = utils.TestSetup.create_TestServiceResource(self, override_resource_name=resource_name)
        test_res_id = body["resource"]["resource_id"]

        # test permission creation
        path = "/users/{usr}/resources/{res}/permissions".format(res=test_res_id, usr=self.usr)
        data = {"permission_name": self.test_resource_perm_name}
        resp = utils.test_request(self, "POST", path, data=data, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 201, expected_method="POST")
        utils.check_val_is_in("permission_name", body)
        utils.check_val_is_in("resource_id", body)
        utils.check_val_is_in("user_id", body)
        utils.check_val_type(body["permission_name"], six.string_types)
        utils.check_val_type(body["resource_id"], int)
        utils.check_val_type(body["user_id"], int)

        # cleanup (delete sub resource should remove child permission)
        utils.TestSetup.delete_TestServiceResource(self, override_resource_name=resource_name)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_PostUserResourcesPermissions_Conflict(self):
        resource_name = "post_res_perm_conflict"
        utils.TestSetup.delete_TestServiceResource(self, override_resource_name=resource_name)
        body = utils.TestSetup.create_TestServiceResource(self, override_resource_name=resource_name)
        test_res_id = body["resource"]["resource_id"]

        path = "/users/{usr}/resources/{res}/permissions".format(res=test_res_id, usr=self.usr)
        data = {"permission_name": self.test_resource_perm_name}
        utils.test_request(self, "POST", path, data=data, headers=self.json_headers, cookies=self.cookies)
        body = utils.TestSetup.check_GetUserResourcePermissions(self, self.usr, resource_id=test_res_id)
        utils.check_val_is_in(self.test_resource_perm_name, body["permission_names"],
                              msg="Can't test for conflicting permissions if it doesn't exist first.")

        resp = utils.test_request(self, "POST", path, data=data, headers=self.json_headers, cookies=self.cookies,
                                  expect_errors=True)
        body = utils.check_response_basic_info(resp, 409, expected_method="POST")
        utils.check_val_is_in("permission_name", body)
        utils.check_val_is_in("resource_id", body)
        utils.check_val_is_in("user_id", body)
        utils.check_val_type(body["permission_name"], six.string_types)
        utils.check_val_type(body["resource_id"], int)
        utils.check_val_type(body["user_id"], int)

        # cleanup (delete sub resource should remove child permission)
        utils.TestSetup.delete_TestServiceResource(self, override_resource_name=resource_name)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_SERVICES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_PostUserResourcesPermissions_ReservedKeyword_AnonymousForbidden(self):
        utils.warn_version(self, "post user permissions forbidden for anonymous user", "3.22", skip=True)

        utils.TestSetup.create_TestService(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res_id = info["resource_id"]
        anon = get_constant("MAGPIE_ANONYMOUS_USER")
        perm = {"name": self.test_service_perm, "access": Access.DENY.value, "scope": Scope.MATCH.value}
        data = {"permission": perm}
        path = "/users/{usr}/resources/{res}/permissions".format(usr=anon, res=res_id)
        resp = utils.test_request(self, "POST", path, json=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 403, expected_method="POST")
        utils.check_val_is_in("anonymous", body["detail"].lower())

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_UpdateUserResourcePermissions(self):
        utils.warn_version(self, "update user permissions", "3.0", skip=True)

        resource_name = "test-user-resource-update-no-conflict"
        utils.TestSetup.delete_TestServiceResource(self, override_resource_name=resource_name)
        body = utils.TestSetup.create_TestServiceResource(self, override_resource_name=resource_name)
        test_res_id = body["resource"]["resource_id"]

        path = "/users/{usr}/resources/{res}/permissions".format(res=test_res_id, usr=self.usr)
        data = {
            "permission": {
                "name": self.test_resource_perm_name,
                "access": Access.ALLOW.value,
                "scope": Scope.MATCH.value,
            }
        }
        # first request creates the permission when it doesn't exist, PUT works exactly as POST does without problem
        resp = utils.test_request(self, "PUT", path, data=data, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 201, expected_method="PUT")  # created, http code indicates new entity
        body = utils.TestSetup.check_GetUserResourcePermissions(self, self.usr, resource_id=test_res_id)
        perm = PermissionSet(data["permission"])
        utils.check_val_is_in("permission_names", body)
        utils.check_val_is_in(str(perm), body["permission_names"],
                              msg="Can't test for conflicting permissions if it doesn't exist first.")

        # second request updates the permission, without raising any conflict and handling delete of the older one
        data["permission"]["access"] = Access.DENY.value
        data["permission"]["scope"] = Scope.RECURSIVE.value
        resp = utils.test_request(self, "PUT", path, data=data, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="PUT")  # updated, http code is different
        perm = PermissionSet(data["permission"], typ=PermissionType.APPLIED)
        utils.check_val_is_in("permission_name", body)
        utils.check_val_is_in(str(perm), body["permission_name"], msg="Permission should have been modified.")
        utils.check_val_is_in("permission", body)
        utils.check_val_equal(perm.json(), body["permission"])

        # validate that fetch of updated permission only contains the new one (older one was deleted/replaced)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(len(body["permissions"]), 1)
        perm_body = body["permissions"][0]  # type: JSON
        utils.check_val_equal(perm_body["access"], data["permission"]["access"])
        utils.check_val_equal(perm_body["name"], data["permission"]["name"])
        utils.check_val_equal(perm_body["scope"], data["permission"]["scope"])

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_SERVICES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_UpdateUserResourcePermissions_ReservedKeyword_AnonymousForbidden(self):
        utils.warn_version(self, "update user permissions forbidden for anonymous user", "3.22", skip=True)

        utils.TestSetup.create_TestService(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res_id = info["resource_id"]
        anon = get_constant("MAGPIE_ANONYMOUS_USER")
        perm = {"name": self.test_service_perm, "access": Access.DENY.value, "scope": Scope.MATCH.value}
        data = {"permission": perm}
        path = "/users/{usr}/resources/{res}/permissions".format(usr=anon, res=res_id)
        resp = utils.test_request(self, "PUT", path, json=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 403, expected_method="PUT")
        utils.check_val_is_in("anonymous", body["detail"].lower())

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_DeleteUserResourcePermission(self):
        utils.warn_version(self, "delete user permissions with body", "3.0", skip=True)

        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        utils.TestSetup.create_TestService(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res_id = info["resource_id"]
        path = "/users/{usr}/resources/{res}/permissions".format(usr=self.test_user_name, res=res_id)
        data = {"permission_name": self.test_resource_perm_name}
        resp = utils.test_request(self, "POST", path, headers=self.json_headers, cookies=self.cookies, json=data)
        utils.check_response_basic_info(resp, 201, expected_method="POST")
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in(self.test_resource_perm_name, body["permission_names"])

        path_perm = "{path}/{perm}".format(path=path, perm=self.test_resource_perm_name)
        resp = utils.test_request(self, "DELETE", path_perm, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method="DELETE")
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_not_in(self.test_resource_perm_name, body["permission_names"])

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_SERVICES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_DeleteUserResourcePermission_ReservedKeyword_AnonymousForbidden(self):
        utils.warn_version(self, "delete user permissions forbidden for anonymous user", "3.22", skip=True)

        utils.TestSetup.create_TestService(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res_id = info["resource_id"]
        anon = get_constant("MAGPIE_ANONYMOUS_USER")
        perm = {"name": self.test_service_perm, "access": Access.DENY.value, "scope": Scope.MATCH.value}
        data = {"permission": perm}
        path = "/users/{usr}/resources/{res}/permissions".format(usr=anon, res=res_id)
        resp = utils.test_request(self, "DELETE", path, json=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 403, expected_method="DELETE")
        utils.check_val_is_in("anonymous", body["detail"].lower())

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_SERVICES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_UpdateUserServicePermissions(self):
        utils.warn_version(self, "update user permissions", "3.0", skip=True)

        # setup initial permission on service
        utils.TestSetup.create_TestGroup(self)
        body = utils.TestSetup.create_TestUser(self)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        test_user_id = info["user_id"]
        body = utils.TestSetup.create_TestService(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=info["resource_id"])
        path = "/users/{}/services/{}/permissions".format(self.test_user_name, self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_equal(len(body["permissions"]), 1)
        perm = body["permissions"][0]  # type: PermissionDict
        utils.check_val_equal(perm["access"], Access.ALLOW.value)
        utils.check_val_equal(perm["scope"], Scope.RECURSIVE.value)

        # update existing permission
        perm = {"name": perm["name"], "access": Access.DENY.value, "scope": Scope.MATCH.value}
        data = {"permission": perm}
        resp = utils.test_request(self, "PUT", path, json=data, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method="PUT")
        perm.update({"type": PermissionType.DIRECT.value})
        expect_perms = [perm]

        # create new permission
        perm = {"name": Permission.WRITE.value}
        data = {"permission": perm}  # only name, others should use defaults
        resp = utils.test_request(self, "PUT", path, json=data, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 201, expected_method="PUT")
        perm.update({"access": Access.ALLOW.value, "scope": Scope.RECURSIVE.value, "type": PermissionType.DIRECT.value})
        expect_perms.append(perm)

        if TestVersion(self.version) >= TestVersion("3.5.0"):
            for perm in expect_perms:
                perm["reason"] = "user:{}:{}".format(test_user_id, self.test_user_name)

        # validate both permissions exist
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        perms = body["permissions"]
        utils.check_val_equal(len(perms), 2, msg="New permission of different name should leave other intact.")
        utils.check_all_equal(perms, expect_perms, any_order=True)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_SERVICES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_UpdateUserServicePermissions_ReservedKeyword_AnonymousForbidden(self):
        utils.warn_version(self, "update user permissions forbidden for anonymous user", "3.22", skip=True)

        utils.TestSetup.create_TestService(self)
        anon = get_constant("MAGPIE_ANONYMOUS_USER")
        perm = {"name": self.test_service_perm, "access": Access.DENY.value, "scope": Scope.MATCH.value}
        data = {"permission": perm}
        path = "/users/{}/services/{}/permissions".format(anon, self.test_service_name)
        resp = utils.test_request(self, "PUT", path, json=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 403, expected_method="PUT")
        utils.check_val_is_in("anonymous", body["detail"].lower())

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_SERVICES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_DeleteUserServicePermission(self):
        utils.warn_version(self, "delete user permissions with body", "3.0", skip=True)

        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        utils.TestSetup.create_TestService(self)
        path = "/users/{usr}/services/{svc}/permissions".format(usr=self.test_user_name, svc=self.test_service_name)
        data = {"permission_name": self.test_service_perm}
        resp = utils.test_request(self, "POST", path, headers=self.json_headers, cookies=self.cookies, json=data)
        utils.check_response_basic_info(resp, 201, expected_method="POST")
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in(self.test_service_perm, body["permission_names"])

        path_perm = "{path}/{perm}".format(path=path, perm=self.test_service_perm)
        resp = utils.test_request(self, "DELETE", path_perm, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method="DELETE")
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_not_in(self.test_service_perm, body["permission_names"])

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_SERVICES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_DeleteUserServicePermission_ReservedKeyword_AnonymousForbidden(self):
        utils.warn_version(self, "delete user permissions forbidden for anonymous user", "3.22", skip=True)

        utils.TestSetup.create_TestService(self)
        anon = get_constant("MAGPIE_ANONYMOUS_USER")
        path = "/users/{usr}/services/{svc}/permissions".format(usr=anon, svc=self.test_service_name)
        data = {"permission_name": self.test_service_perm}
        resp = utils.test_request(self, "DELETE", path, json=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 403, expected_method="DELETE")
        utils.check_val_is_in("anonymous", body["detail"].lower())

        path_perm = "{path}/{perm}".format(path=path, perm=self.test_service_perm)
        resp = utils.test_request(self, "DELETE", path_perm, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 403, expected_method="DELETE")
        utils.check_val_is_in("anonymous", body["detail"].lower())

    @runner.MAGPIE_TEST_PERMISSIONS
    def test_PatchPermissions(self):
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        utils.TestSetup.create_TestService(self, override_service_type="thredds")

        resource_names = ["folder1", "folder2", "folder3", "the-file"]

        data = {
            "permissions": [
                {
                    "resource_name": self.test_service_name,
                    "resource_type": "service",
                    "permission": None
                },
                {
                    "resource_name": resource_names[0],
                    "resource_type": "directory"
                },
                {
                    "resource_name": resource_names[1],
                    "resource_type": "directory",
                    "permission": "browse",
                    "group": self.test_group_name,
                    "action": "create"
                }
            ]
        }  # type: JSON
        resp = utils.test_request(self, "PATCH", "/permissions", headers=self.json_headers,
                                  cookies=self.cookies, json=data)
        utils.check_response_basic_info(resp, 200, expected_method="PATCH")

        def check_permissions(permissions_data):
            """
            Utility function that checks if resource and permissions found in data were successfully create/removed.
            """
            _path = "/services/{}/resources".format(self.test_service_name)
            _resp = utils.test_request(self, "GET", _path, headers=self.json_headers, cookies=self.cookies)
            _info = utils.check_response_basic_info(_resp)  # type: JSON
            resources = _info[self.test_service_name]["resources"]

            for perm_entry in permissions_data["permissions"][1:]:  # skip first resource, which is the service
                target_res = [res for res in resources.values() if res["resource_name"] == perm_entry["resource_name"]]
                # target resource should exist
                assert len(target_res) == 1
                target_res = target_res[0]

                if perm_entry.get("permission"):
                    perm = perm_entry["permission"]
                    if isinstance(perm, dict):
                        perm = "{}-{}-{}".format(perm["name"], perm["access"], perm["scope"])
                    check_paths = []
                    if perm_entry.get("user"):
                        check_paths.append(
                            "/users/{}/resources/{}/permissions".format(self.test_user_name, target_res["resource_id"]))
                    if perm_entry.get("group"):
                        check_paths.append("/groups/{}/resources/{}/permissions".format(
                            self.test_group_name, target_res["resource_id"]))
                    for _path in check_paths:
                        _resp = utils.test_request(self, "GET", _path, headers=self.json_headers, cookies=self.cookies)
                        _body = utils.check_response_basic_info(_resp)
                        if perm_entry.get("action") and perm_entry["action"] == "remove":
                            utils.check_val_not_in(perm, _body["permission_names"])
                        else:
                            utils.check_val_is_in(perm, _body["permission_names"])
                resources = target_res["children"]

        check_permissions(data)

        # Test second patch request, with additional resources/permissions
        data["permissions"].append({
            "resource_name": resource_names[2],
            "resource_type": "directory",
            "permission": "browse",
            "group": self.test_group_name,
            "user": self.test_user_name,
            "action": "create"
        })
        data["permissions"].append({
            "resource_name": resource_names[3],
            "resource_type": "file",
            "permission": {
                "name": "read",
                "access": "deny",
                "scope": "match"
            },
            "user": self.test_user_name,
            "action": "create"
        })
        resp = utils.test_request(self, "PATCH", "/permissions", headers=self.json_headers,
                                  cookies=self.cookies, json=data)
        utils.check_response_basic_info(resp, 200, expected_method="PATCH")
        check_permissions(data)

        # Delete permissions
        for i in range(len(data["permissions"])):
            data["permissions"][i]["action"] = "remove"
        resp = utils.test_request(self, "PATCH", "/permissions", headers=self.json_headers,
                                  cookies=self.cookies, json=data)
        utils.check_response_basic_info(resp, 200, expected_method="PATCH")
        check_permissions(data)

    @runner.MAGPIE_TEST_PERMISSIONS
    def test_PatchPermissions_InvalidUserGroup(self):
        # Test with invalid group
        data = {
            "permissions": [
                {
                    "resource_name": self.test_service_name,
                    "resource_type": "service",
                    "permission": "browse",
                    "group": "invalid_group",
                }
            ]
        }
        path = "/permissions"
        resp = utils.test_request(self, "PATCH", path, headers=self.json_headers, expect_errors=True,
                                  cookies=self.cookies, json=data)
        body = utils.check_response_basic_info(resp, 400, expected_method="PATCH")
        utils.check_error_param_structure(body)

        # Test with invalid user
        data = {
            "permissions": [
                {
                    "resource_name": self.test_service_name,
                    "resource_type": "service",
                    "permission": "browse",
                    "user": "invalid_user",
                }
            ]
        }
        path = "/permissions"
        resp = utils.test_request(self, "PATCH", path, headers=self.json_headers, expect_errors=True,
                                  cookies=self.cookies, json=data)
        body = utils.check_response_basic_info(resp, 400, expected_method="PATCH")
        utils.check_error_param_structure(body)

    @runner.MAGPIE_TEST_PERMISSIONS
    def test_PatchPermissions_InvalidResourceType(self):
        # Test with invalid service
        data = {
            "permissions": [
                {
                    "resource_name": self.test_service_name,
                    "resource_type": "directory"  # 1st resource should always have the `service` type
                }
            ]
        }
        path = "/permissions"
        resp = utils.test_request(self, "PATCH", path, headers=self.json_headers, expect_errors=True,
                                  cookies=self.cookies, json=data)
        body = utils.check_response_basic_info(resp, 400, expected_method="PATCH")
        utils.check_error_param_structure(body, param_value=data["permissions"])

        # Test with invalid resource
        data = {
            "permissions": [
                {
                    "resource_name": self.test_service_name,
                    "resource_type": "service",
                    "permission": None
                },
                {
                    "resource_name": "resource",
                    "resource_type": "service"  # only the 1st resource should have the `service` type
                }
            ]
        }
        path = "/permissions"
        resp = utils.test_request(self, "PATCH", path, headers=self.json_headers, expect_errors=True,
                                  cookies=self.cookies, json=data)
        body = utils.check_response_basic_info(resp, 400, expected_method="PATCH")
        utils.check_error_param_structure(body, param_value=data["permissions"])

    def create_validate_permissions(self,
                                    test_user_name,                     # type: Str
                                    test_resource_id,                   # type: int # resource to validate perm against
                                    new_resource_id,                    # type: Optional[int] # resource to create perm
                                    new_user_group_type,                # type: Optional[Str] # type "user"/"group"
                                    new_user_group_name,                # type: Optional[Str] # name of user/group
                                    new_permission,                     # type: Optional[PermissionSet]
                                    expected_inherited_perm_reasons,    # type: List[Tuple[PermissionSet, Str]]
                                    expected_resolved_perm_reasons,     # type: List[Tuple[PermissionSet, Str]]
                                    expected_effective_perm_reasons,    # type: List[Tuple[PermissionSet, Str]]
                                    error_prefix="",                    # type: Str
                                    ):                                  # type: (...) -> None
        """
        Optionally create some user/group permission on an existing resource, and then validate expected permissions
        according to each resolution method query ``inherited``, ``resolved``, ``effective``. List of expected
        permissions for each case must be fully defined, and provided with (pre-set) ``type`` and expected ``reason``.

        .. seealso::
            - :meth:`test_GetUserResourcePermissions_CombinedMultiplePermissions`
            - :meth:`test_GetUserResourcePermissions_PermissionsHierarchyResolution`
        """
        user_path = "/users/{}/resources/{}/permissions".format(test_user_name, test_resource_id)
        user_path_inherit = "{}?inherited=true".format(user_path)
        user_path_resolve = "{}?resolved=true".format(user_path)
        user_path_effect = "{}?effective=true".format(user_path)
        if new_permission is not None:
            utils.TestSetup.update_TestAnyResourcePermission(self, new_user_group_type, "POST",
                                                             override_item_name=new_user_group_name,
                                                             override_resource_id=new_resource_id,
                                                             override_permission=new_permission)
        # expected permissions can have more than one entry if the names are not the same, otherwise always only one
        _expect_inherit = [_perm[0].json() for _perm in expected_inherited_perm_reasons]  # type: List[JSON]
        for i, (_, _reason) in enumerate(expected_inherited_perm_reasons):
            _expect_inherit[i]["reason"] = _reason
        _expect_resolve = [_perm[0].json() for _perm in expected_resolved_perm_reasons]  # type: List[JSON]
        for i, (_, _reason) in enumerate(expected_resolved_perm_reasons):
            _expect_resolve[i]["reason"] = _reason
        _expect_effect = [_perm[0].json() for _perm in expected_effective_perm_reasons]  # type: List[JSON]
        for i, (_, _reason) in enumerate(expected_effective_perm_reasons):
            _expect_effect[i]["reason"] = _reason
        # tests
        error_prefix = "[{}]: ".format(error_prefix) if error_prefix else ""
        _resp = utils.test_request(self, "GET", user_path_inherit, headers=self.json_headers, cookies=self.cookies)
        _body = utils.check_response_basic_info(_resp)
        _msg = "{}Test inherited permissions".format(error_prefix)
        utils.check_all_equal(_body["permissions"], _expect_inherit, any_order=True, msg=_msg)
        _resp = utils.test_request(self, "GET", user_path_resolve, headers=self.json_headers, cookies=self.cookies)
        _body = utils.check_response_basic_info(_resp)
        _msg = "{}Test resolved permissions".format(error_prefix)
        utils.check_all_equal(_body["permissions"], _expect_resolve, any_order=True, msg=_msg)
        _resp = utils.test_request(self, "GET", user_path_effect, headers=self.json_headers, cookies=self.cookies)
        _body = utils.check_response_basic_info(_resp)
        _msg = "{}Test effective permissions".format(error_prefix)
        utils.check_all_equal(_body["permissions"], _expect_effect, any_order=True, msg=_msg)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_PUBLIC
    @runner.MAGPIE_TEST_PERMISSIONS
    @runner.MAGPIE_TEST_FUNCTIONAL
    def test_GetUserResourcePermissions_MultipleGroupPermissions(self):
        """
        Validate the merging strategy that produces ``inherited``, ``resolved`` and ``effective`` permissions with query
        parameters considering user is member of *multiple groups* which each can have conflicting permission
        specifications on a corresponding resource.

        .. seealso::
            :meth:`test_GetUserResourcePermissions_PermissionsHierarchyResolution`
        """
        utils.warn_version(self, "inherited/effective prioritized permissions resolution", "3.5.0", skip=True)

        # setup
        test_group_1 = "unittest-test-{!s}".format(uuid.uuid4())
        test_group_2 = "unittest-test-{!s}".format(uuid.uuid4())
        anonym_group = get_constant("MAGPIE_ANONYMOUS_GROUP")
        info = utils.TestSetup.get_GroupInfo(self, override_group_name=anonym_group)
        anonym_id = info["group_id"]
        anonym_reason = "group:{}:{}".format(anonym_id, anonym_group)
        body = utils.TestSetup.create_TestGroup(self, override_group_name=test_group_1)
        info = utils.TestSetup.get_GroupInfo(self, override_body=body)
        grp1_id = info["group_id"]
        grp1_reason = "group:{}:{}".format(grp1_id, test_group_1)
        body = utils.TestSetup.create_TestGroup(self, override_group_name=test_group_2)
        info = utils.TestSetup.get_GroupInfo(self, override_body=body)
        grp2_id = info["group_id"]
        grp2_reason = "group:{}:{}".format(grp2_id, test_group_2)
        body = utils.TestSetup.create_TestUser(self, override_group_name=anonym_group)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        user_id = info["user_id"]
        test_user = self.test_user_name
        user_reason = "user:{}:{}".format(user_id, test_user)
        utils.TestSetup.assign_TestUserGroup(self, override_group_name=test_group_1)
        utils.TestSetup.assign_TestUserGroup(self, override_group_name=test_group_2)
        svc_id, _, res_id = utils.TestSetup.create_TestServiceResourceTree(self, resource_depth=2)
        perm1_name = self.test_service_resource_perms[0]
        perm2_name = self.test_service_resource_perms[1]

        # note:
        #  For all created 'PermissionSet' that follows, the **expected** 'PermissionType' is defined to simplify
        #  comparison checks with JSON response. That field is ignored during creation/deletion of the permission.

        # note:
        #   Effective permissions are always MATCH as they resolve the RECURSIVE aspect of the resource tree.
        #   All possible permission names (for the evaluated Service type) are also always all present in the response.
        #   Until the last test, the default reason is therefore returned for the 2nd permission as none was created.

        effect_perm1_allow = PermissionSet(perm1_name, Access.ALLOW, Scope.MATCH, PermissionType.EFFECTIVE)
        effect_perm1_deny = PermissionSet(perm1_name, Access.DENY, Scope.MATCH, PermissionType.EFFECTIVE)
        effect_perm2_deny = PermissionSet(perm2_name, Access.DENY, Scope.MATCH, PermissionType.EFFECTIVE)

        # with only special anonymous group permission, it should be found directly
        # ==================== | User   | Group1 | Group2 | Anonymous | Inherit | Resolve | Effective
        #   Service            |        |        |        |           |         |         | ...
        #       Resource1      |        |        |        |           |         |         | ...
        #           Resource2  |        |        |        | rDM       | rDM     | rDM     | rDM(a), w-D-M(default)
        perm1 = PermissionSet(perm1_name, Access.DENY, Scope.MATCH, PermissionType.INHERITED)
        self.create_validate_permissions(
            test_user, res_id, res_id, "group", anonym_group, perm1,
            [(perm1, anonym_reason)],
            [(perm1, anonym_reason)],  # because it is the only existing permission, equal to inherited
            [(effect_perm1_deny, anonym_reason), (effect_perm2_deny, PERMISSION_REASON_DEFAULT)]
        )

        # with special anonymous group deny permission on resource and other group allow permission at higher scope,
        # that generic group prevails over anonymous during effective resolution, even if normally deny > allow
        # inherited local scope remains with previous anonymous permission as higher group permission is not resolved
        # ==================== | User   | Group1 | Group2 | Anonymous | Inherit | Resolve | Effective
        #   Service            |        | rAR    |        |           | rAR     | rAR     | ...
        #       Resource1      |        |        |        |           |         |         | ...
        #           Resource2  |        |        |        | rDM       | rDM     | rDM     | rAM(g1), w-D-M(default)
        perm2 = PermissionSet(perm1_name, Access.ALLOW, Scope.RECURSIVE, PermissionType.INHERITED)
        self.create_validate_permissions(
            test_user, res_id, svc_id, "group", test_group_1, perm2,
            [(perm1, anonym_reason)],
            [(perm1, anonym_reason)],  # same as previously, local scope only sees the anonymous perm
            [(effect_perm1_allow, grp1_reason), (effect_perm2_deny, PERMISSION_REASON_DEFAULT)]
        )

        # add second group permission of higher priority due to access DENY > ALLOW, but still of equal group priority
        # ensures that when anonymous lower priority gets overridden by either (group1|group2) during tree-level scope
        # evaluation, corresponding group priority overridden will continue considering other comparable group
        # permissions for combined resolution at that same level
        # ==================== | User   | Group1 | Group2 | Anonymous | Inherit | Resolve | Effective
        #   Service            |        | rAR    | rDR    |           | rDR     | rDR     | ...
        #       Resource1      |        |        |        |           |         |         | ...
        #           Resource2  |        |        |        | rDM       | rDM     | rDM     | rDM(g1), w-D-M(default)
        perm3 = PermissionSet(perm1_name, Access.DENY, Scope.RECURSIVE, PermissionType.INHERITED)
        self.create_validate_permissions(
            test_user, res_id, svc_id, "group", test_group_2, perm3,
            [(perm1, anonym_reason)],
            [(perm1, anonym_reason)],  # same as previously, local scope only sees the anonymous perm
            [(effect_perm1_deny, grp2_reason), (effect_perm2_deny, PERMISSION_REASON_DEFAULT)]
        )

        # delete both group permission on service for following tests
        # ensure that they will validate the right local scope and not infer result from those permissions
        utils.TestSetup.delete_TestGroupResourcePermission(self, ignore_missing=False, override_resource_id=svc_id,
                                                           override_permission=perm2, override_group_name=test_group_1)
        utils.TestSetup.delete_TestGroupResourcePermission(self, ignore_missing=False, override_resource_id=svc_id,
                                                           override_permission=perm3, override_group_name=test_group_2)

        # generic group allow permission on same resource must be found instead of anonymous deny
        # (generic group > anonymous group)
        # ==================== | User   | Group1 | Group2 | Anonymous | Inherit | Resolve | Effective
        #   Service            |        |        |        |           |         |         | ...
        #       Resource1      |        |        |        |           |         |         | ...
        #           Resource2  |        | rAM    |        | rDM       | [multi] | rAM     | rAM(g1), wDM(default)
        perm4 = PermissionSet(perm1_name, Access.ALLOW, Scope.MATCH, PermissionType.INHERITED)
        self.create_validate_permissions(
            test_user, res_id, res_id, "group", test_group_1, perm4,
            [(perm4, grp1_reason), (perm1, anonym_reason)],  # full listing still has anonymous perm
            [(perm4, grp1_reason)],                          # resolve will have only prioritized group
            [(effect_perm1_allow, grp1_reason), (effect_perm2_deny, PERMISSION_REASON_DEFAULT)]
        )

        # add second group recursive modifier that should become prioritized over match of first group (higher scope)
        # because those are different groups, two permissions of same name can exist simultaneously on the same resource
        # ==================== | User   | Group1 | Group2 | Anonymous | Inherit | Resolve | Effective
        #   Service            |        |        |        |           |         |         | ...
        #       Resource1      |        |        |        |           |         |         | ...
        #           Resource2  |        | rAM    | rAR    | rDM       | [multi] | rAR     | rAM(g2), wDM(default)
        # note:
        #   In this case, scope change only modifies inherited interpretation of the permission
        #   (eg: indication that lower resource will also be affected instead of only this local resource).
        #   Effective resolution still return the same allow match as both permissions have that access.
        perm5 = PermissionSet(perm1_name, Access.ALLOW, Scope.RECURSIVE, PermissionType.INHERITED)
        self.create_validate_permissions(
            test_user, res_id, res_id, "group", test_group_2, perm5,
            [(perm5, grp2_reason), (perm4, grp1_reason), (perm1, anonym_reason)],  # prev perms remain
            [(perm5, grp2_reason)],  # because RECURSIVE > MATCH, group2 is prioritized
            [(effect_perm1_allow, grp2_reason), (effect_perm2_deny, PERMISSION_REASON_DEFAULT)]
        )

        # replace first group allow permission access to deny, it should then take priority over the second group allow
        # ==================== | User   | Group1 | Group2 | Anonymous | Inherit | Resolve   | Effective
        #   Service            |        |        |        |           |         |           | ...
        #       Resource1      |        |        |        |           |         |           | ...
        #           Resource2  |        | rDM    | rAR    | rDM       | [multi] | rDM(g1)   | rDM(g1), wDM(default)
        utils.TestSetup.delete_TestGroupResourcePermission(self, ignore_missing=False, override_resource_id=res_id,
                                                           override_permission=perm4, override_group_name=test_group_1)
        perm6 = PermissionSet(perm1_name, Access.DENY, Scope.MATCH, PermissionType.INHERITED)
        self.create_validate_permissions(
            test_user, res_id, res_id, "group", test_group_1, perm6,
            [(perm5, grp2_reason), (perm6, grp1_reason), (perm1, anonym_reason)],  # perm4->perm6 (DENY)
            [(perm6, grp1_reason)],  # because DENY > ALLOW, group1 returns as the most prioritized
            [(effect_perm1_deny, grp1_reason), (effect_perm2_deny, PERMISSION_REASON_DEFAULT)]
        )

        # apply 'allow' user permission on parent service (on level above, not same resource as previous tests)
        # allow user permission takes priority over deny from second group, but only during effective resolution
        # even if second group deny still exists, the user allow permission takes priority as it is more specific
        # during check of local inherited permissions (no recursive considered), second group deny remains the result
        # ==================== | User   | Group1 | Group2 | Anonymous | Inherit | Resolve   | Effective
        #   Service            | rAR    |        |        |           | rAR     | rAR(u)    | ...
        #       Resource1      |        |        |        |           |         |           | ...
        #           Resource2  |        | rDM    | rAR    | rDM       | [multi] | rDM(g1)   | rAM(u), wDM(default)
        perm7 = PermissionSet(perm1_name, Access.ALLOW, Scope.RECURSIVE, PermissionType.DIRECT)
        self.create_validate_permissions(
            test_user, res_id, svc_id, "user", self.test_user_name, perm7,
            [(perm5, grp2_reason), (perm6, grp1_reason), (perm1, anonym_reason)],  # idem
            [(perm6, grp1_reason)],  # still the same, locally not affect by new parent permission
            [(effect_perm1_allow, user_reason), (effect_perm2_deny, PERMISSION_REASON_DEFAULT)]
        )

        # apply user direct permission directly on the targeted resource
        # now all previous group inherited permissions should be completely ignored as user takes priority at same level
        # ==================== | User   | Group1 | Group2 | Anonymous | Inherit | Resolve   | Effective
        #   Service            | rAR    |        |        |           | rAR     | rAR(u)    | ...
        #       Resource1      |        |        |        |           |         |           | ...
        #           Resource2  | rAM    | rDM    | rAR    | rDM       | [multi] | rAM(u)    | rAM(u), wDM(default)
        perm8 = PermissionSet(perm1_name, Access.ALLOW, Scope.MATCH, PermissionType.DIRECT)
        self.create_validate_permissions(
            test_user, res_id, res_id, "user", self.test_user_name, perm8,
            [(perm8, user_reason), (perm5, grp2_reason), (perm6, grp1_reason), (perm1, anonym_reason)],
            [(perm8, user_reason)],  # because USER > GROUP
            [(effect_perm1_allow, user_reason), (effect_perm2_deny, PERMISSION_REASON_DEFAULT)]
        )

        # add a completely different permission name to validate that previous resolution of user-direct permission
        # doesn't interfere with other group inherited permissions resolution
        # ==================== | User   | Group1   | Group2 | Anonym | Inherit      | Resolve         | Effective
        #   Service            | rAR    |          |        |        | rAR          | rAR(u)          | ...
        #       Resource1      |        |          |        |        |              |                 | ...
        #           Resource2  | rAM    | rDM, wDM | rAR    | rDM    | [multi], wDM | rAM(u), wDM(g1) | rAM(u), wDM(g1)
        perm9 = PermissionSet(perm2_name, Access.DENY, Scope.MATCH, PermissionType.INHERITED)
        self.create_validate_permissions(
            test_user, res_id, res_id, "group", test_group_1, perm9,
            [(perm8, user_reason), (perm5, grp2_reason), (perm6, grp1_reason), (perm1, anonym_reason),
             (perm9, grp1_reason)],  # all previous permissions untouched, only new one added
            [(perm8, user_reason), (perm9, grp1_reason)],  # resolved with prioritized regrouped by name
            [(effect_perm1_allow, user_reason), (effect_perm2_deny, grp1_reason)]
        )

        # set an exactly equivalent permission as the previous one created, but using the second group this time
        # because the two groups share equal priority and same permissions name/modifiers, none can be favored
        # ==================== | User   | Group1   | Group2   | Anonym | Inherit    | Resolve        | Effective
        #   Service            | rAR    |          |          |        | rAR        | rAR(u)         | ...
        #       Resource1      |        |          |          |        |            |                | ...
        #           Resource2  | rAM    | rDM, wDM | rAR, wDM | rDM    | [multi] x2 | rAM(u), wDM(M) | rAM(u), wDM(M)
        self.create_validate_permissions(
            test_user, res_id, res_id, "group", test_group_2, perm9,  # same permission, different group
            [(perm8, user_reason), (perm5, grp2_reason), (perm6, grp1_reason), (perm1, anonym_reason),
             (perm9, grp1_reason), (perm9, grp2_reason)],  # again everything remains, but adds new one
            [(perm8, user_reason), (perm9, PERMISSION_REASON_MULTIPLE)],  # reason multiple equal groups
            [(effect_perm1_allow, user_reason), (effect_perm2_deny, PERMISSION_REASON_MULTIPLE)]
        )

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_PERMISSIONS
    @runner.MAGPIE_TEST_FUNCTIONAL
    def test_GetUserResourcePermissions_PermissionsHierarchyResolution(self):
        """
        Extensive test validating combined resolution against user, *normal* group, and *special* group  priorities, and
        considering that each combination has multi-level permission defined to resolve inheritance, as well as
        Allow/Deny modifiers permutations applied on different level in the resources hierarchy.

        The hierarchy is defined for each case as::

            parent-service              <-- 1st permission applied
                middle-resource
                    child-resource      <-- 2nd permission applied

        For each combination, there is always only one :term:`Applied Permission` for a user or group per resource in
        the hierarchy. This makes :term:`Inherited Permissions <Inherited Permission>` and
        :term:`Resolved Permissions <Inherited Permission>` field ``reasons`` much
        easier to validate as there are no intra-resource (same) permission resolution, only inter-resource (distinct)
        permission inheritance according to local-level priorities, making ``reason`` always single-entry.
        These are highlighted by the corresponding arrow comments in the code.

        During ``effective`` resolution though, the result will depend on user/group priority, parent/child order of
        resources onto which the permissions were applied, as well as their ``access`` modifier.

        All permissions are created with :attr:`Scope.RECURSIVE` to evaluate hierarchy resolution.
        Created user is always provided membership to both the test-group and the anonymous special group.

        .. seealso::
            - :meth:`test_GetUserResourcePermissions_CombinedMultiplePermissions`
        """
        utils.warn_version(self, "inherited/effective prioritized permissions resolution", "3.5.0", skip=True)

        # setup user/group
        u_n = self.test_user_name
        g_n = "unittest-test-{!s}".format(uuid.uuid4())
        a_n = get_constant("MAGPIE_ANONYMOUS_GROUP")
        info = utils.TestSetup.get_GroupInfo(self, override_group_name=a_n)
        a_id = info["group_id"]
        a_r = "group:{}:{}".format(a_id, a_n)
        body = utils.TestSetup.create_TestGroup(self, override_group_name=g_n)
        info = utils.TestSetup.get_GroupInfo(self, override_body=body)
        g_id = info["group_id"]
        g_r = "group:{}:{}".format(g_id, g_n)
        body = utils.TestSetup.create_TestUser(self, override_group_name=a_n)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        u_id = info["user_id"]
        u_r = "user:{}:{}".format(u_id, u_n)
        utils.TestSetup.assign_TestUserGroup(self, override_group_name=g_n)
        perm_name = self.test_service_resource_perms[0]
        undef_perms = set(self.test_service_resource_perms) - {perm_name}
        p_A, p_D = Access.ALLOW, Access.DENY  # noqa  # aliases just to make combinations on same line "easier" to read

        # for each of the following test combinations, items are defined as:
        #   (service-user/group, service-perm, resource-user/group, resource-perm,      # permissions creation items
        #    [inherit-perm/reasons], [resolve-perm/reasons], [effective-perm/reasons],  # expected service permissions
        #    [inherit-perm/reasons], [resolve-perm/reasons], [effective-perm/reasons])  # expected resource permissions
        # order is not really important for actual test, but they are somewhat placed by least to more specific,
        # and by least to more restrictive, for 1st/2nd resource, to help lookup during debug in case of problem
        combinations = [
            # pylint: disable=C0301
            #                +------------------------------------------------+-------------+ matching single-entry
            #                |                                                |             | (inherited/resolved)
            #      +---------c------+-------------+ matching single-entry     |             |
            #      |         |      |             | (inherited/resolved)      |             |
            #      v         v      v             v                           v             v
            #  items to create  |     expected permissions on service     |     expected permissions on resource    |  test
            #  (applied perms)  | inherited     resolved      effective   | inherited     resolved      effective   |  case
            (a_n, p_A, a_n, p_A, [(p_A, a_r)], [(p_A, a_r)], [(p_A, a_r)], [(p_A, a_r)], [(p_A, a_r)], [(p_A, a_r)]),  # 01
            (a_n, p_A, a_n, p_D, [(p_A, a_r)], [(p_A, a_r)], [(p_A, a_r)], [(p_D, a_r)], [(p_D, a_r)], [(p_D, a_r)]),  # 02
            (a_n, p_D, a_n, p_A, [(p_D, a_r)], [(p_D, a_r)], [(p_D, a_r)], [(p_A, a_r)], [(p_A, a_r)], [(p_A, a_r)]),  # 03
            (a_n, p_D, a_n, p_D, [(p_D, a_r)], [(p_D, a_r)], [(p_D, a_r)], [(p_D, a_r)], [(p_D, a_r)], [(p_D, a_r)]),  # 04
            (a_n, p_A, g_n, p_A, [(p_A, a_r)], [(p_A, a_r)], [(p_A, a_r)], [(p_A, g_r)], [(p_A, g_r)], [(p_A, g_r)]),  # 05
            (a_n, p_A, g_n, p_D, [(p_A, a_r)], [(p_A, a_r)], [(p_A, a_r)], [(p_D, g_r)], [(p_D, g_r)], [(p_D, g_r)]),  # 06
            (a_n, p_D, g_n, p_A, [(p_D, a_r)], [(p_D, a_r)], [(p_D, a_r)], [(p_A, g_r)], [(p_A, g_r)], [(p_A, g_r)]),  # 07
            (a_n, p_D, g_n, p_D, [(p_D, a_r)], [(p_D, a_r)], [(p_D, a_r)], [(p_D, g_r)], [(p_D, g_r)], [(p_D, g_r)]),  # 08
            (a_n, p_A, u_n, p_A, [(p_A, a_r)], [(p_A, a_r)], [(p_A, a_r)], [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)]),  # 09
            (a_n, p_A, u_n, p_D, [(p_A, a_r)], [(p_A, a_r)], [(p_A, a_r)], [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)]),  # 10
            (a_n, p_D, u_n, p_A, [(p_D, a_r)], [(p_D, a_r)], [(p_D, a_r)], [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)]),  # 11
            (a_n, p_D, u_n, p_D, [(p_D, a_r)], [(p_D, a_r)], [(p_D, a_r)], [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)]),  # 12
            # ---
            (g_n, p_A, a_n, p_A, [(p_A, g_r)], [(p_A, g_r)], [(p_A, g_r)], [(p_A, a_r)], [(p_A, a_r)], [(p_A, g_r)]),  # 13
            (g_n, p_A, a_n, p_D, [(p_A, g_r)], [(p_A, g_r)], [(p_A, g_r)], [(p_D, a_r)], [(p_D, a_r)], [(p_A, g_r)]),  # 14
            (g_n, p_D, a_n, p_A, [(p_D, g_r)], [(p_D, g_r)], [(p_D, g_r)], [(p_A, a_r)], [(p_A, a_r)], [(p_D, g_r)]),  # 15
            (g_n, p_D, a_n, p_D, [(p_D, g_r)], [(p_D, g_r)], [(p_D, g_r)], [(p_D, a_r)], [(p_D, a_r)], [(p_D, g_r)]),  # 16
            (g_n, p_A, g_n, p_A, [(p_A, g_r)], [(p_A, g_r)], [(p_A, g_r)], [(p_A, g_r)], [(p_A, g_r)], [(p_A, g_r)]),  # 17
            (g_n, p_A, g_n, p_D, [(p_A, g_r)], [(p_A, g_r)], [(p_A, g_r)], [(p_D, g_r)], [(p_D, g_r)], [(p_D, g_r)]),  # 18
            (g_n, p_D, g_n, p_A, [(p_D, g_r)], [(p_D, g_r)], [(p_D, g_r)], [(p_A, g_r)], [(p_A, g_r)], [(p_A, g_r)]),  # 19
            (g_n, p_D, g_n, p_D, [(p_D, g_r)], [(p_D, g_r)], [(p_D, g_r)], [(p_D, g_r)], [(p_D, g_r)], [(p_D, g_r)]),  # 20
            (g_n, p_A, u_n, p_A, [(p_A, g_r)], [(p_A, g_r)], [(p_A, g_r)], [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)]),  # 21
            (g_n, p_A, u_n, p_D, [(p_A, g_r)], [(p_A, g_r)], [(p_A, g_r)], [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)]),  # 22
            (g_n, p_D, u_n, p_A, [(p_D, g_r)], [(p_D, g_r)], [(p_D, g_r)], [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)]),  # 23
            (g_n, p_D, u_n, p_D, [(p_D, g_r)], [(p_D, g_r)], [(p_D, g_r)], [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)]),  # 24
            # ---
            (u_n, p_A, a_n, p_A, [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)], [(p_A, a_r)], [(p_A, a_r)], [(p_A, u_r)]),  # 25
            (u_n, p_A, a_n, p_D, [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)], [(p_D, a_r)], [(p_D, a_r)], [(p_A, u_r)]),  # 26
            (u_n, p_D, a_n, p_A, [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)], [(p_A, a_r)], [(p_A, a_r)], [(p_D, u_r)]),  # 27
            (u_n, p_D, a_n, p_D, [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)], [(p_D, a_r)], [(p_D, a_r)], [(p_D, u_r)]),  # 28
            (u_n, p_A, g_n, p_A, [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)], [(p_A, g_r)], [(p_A, g_r)], [(p_A, u_r)]),  # 29
            (u_n, p_A, g_n, p_D, [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)], [(p_D, g_r)], [(p_D, g_r)], [(p_A, u_r)]),  # 30
            (u_n, p_D, g_n, p_A, [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)], [(p_A, g_r)], [(p_A, g_r)], [(p_D, u_r)]),  # 31
            (u_n, p_D, g_n, p_D, [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)], [(p_D, g_r)], [(p_D, g_r)], [(p_D, u_r)]),  # 32
            (u_n, p_A, u_n, p_A, [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)]),  # 33
            (u_n, p_A, u_n, p_D, [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)], [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)]),  # 34
            (u_n, p_D, u_n, p_A, [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)], [(p_A, u_r)], [(p_A, u_r)], [(p_A, u_r)]),  # 35
            (u_n, p_D, u_n, p_D, [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)], [(p_D, u_r)]),  # 36
        ]
        # self-validation of test that all combinations are indeed defined (avoid incorrectly defined/edited test)
        # repeat each set of possible target/access, representing one per service/resource: total = 36 use cases
        valid_combo = list(itertools.product([u_n, g_n, a_n], [p_A, p_D], [u_n, g_n, a_n], [p_A, p_D]))
        test_combo = [test[:4] for test in combinations]
        utils.check_all_equal(test_combo, valid_combo, any_order=True, msg="invalid self-validation of combinations.")

        # actual test
        for i, (test_target1, test_access1, test_target2, test_access2,
                expect_inherited1, expect_resolved1, expect_effective1,
                expect_inherited2, expect_resolved2, expect_effective2) in enumerate(combinations):
            # to guarantee that everything is applied properly and not carried over between iterations,
            # recreate service from scratch every single time (all permissions under it are flushed automatically)
            utils.TestSetup.delete_TestService(self)
            utils.TestSetup.create_TestService(self)
            body = utils.TestSetup.create_TestService(self)
            info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
            svc_id = info["resource_id"]  # parent service (1st permission)
            body = utils.TestSetup.create_TestResource(self, parent_resource_id=svc_id)
            info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
            res_id = info["resource_id"]  # middle resource, just to ensure inheritance resolves all the way
            body = utils.TestSetup.create_TestResource(self, parent_resource_id=res_id)
            info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
            res_id = info["resource_id"]  # child resource (2nd permission)
            # create the combination permissions
            # (pre-create both here to correctly resolve using both during validate utility call)
            item1_type = "user" if test_target1 == u_n else "group"
            item2_type = "user" if test_target2 == u_n else "group"
            perm1 = PermissionSet(perm_name, test_access1, Scope.RECURSIVE)
            perm2 = PermissionSet(perm_name, test_access2, Scope.RECURSIVE)
            utils.TestSetup.update_TestAnyResourcePermission(self, item1_type, "POST",
                                                             override_item_name=test_target1,
                                                             override_resource_id=svc_id,
                                                             override_permission=perm1)
            utils.TestSetup.update_TestAnyResourcePermission(self, item2_type, "POST",
                                                             override_item_name=test_target2,
                                                             override_resource_id=res_id,
                                                             override_permission=perm2)
            # test expected results of current combination
            # - inherited & resolved should always have same type as created permission (since only 1 on that resource)
            # - effective are always overridden by the hierarchical resolution with MATCH/EFFECTIVE, with prioritized
            #   reason, but missing permissions are added for all applicable ones with default DENY and MISSING reason
            perm1_type = PermissionType.DIRECT if test_target1 == u_n else PermissionType.INHERITED
            perm2_type = PermissionType.DIRECT if test_target2 == u_n else PermissionType.INHERITED
            perm_effect = PermissionType.EFFECTIVE
            for j, (access, reason) in enumerate(expect_inherited1):
                expect_inherited1[j] = PermissionSet(perm_name, access, Scope.RECURSIVE, perm1_type), reason
            for j, (access, reason) in enumerate(expect_resolved1):
                expect_resolved1[j] = PermissionSet(perm_name, access, Scope.RECURSIVE, perm1_type), reason
            for j, (access, reason) in enumerate(expect_effective1):
                expect_effective1[j] = PermissionSet(perm_name, access, Scope.MATCH, perm_effect), reason
            for perm in undef_perms:
                perm_reason = (PermissionSet(perm, p_D, Scope.MATCH, perm_effect), PERMISSION_REASON_DEFAULT)
                expect_effective1.append(perm_reason)
            for j, (access, reason) in enumerate(expect_inherited2):
                expect_inherited2[j] = PermissionSet(perm_name, access, Scope.RECURSIVE, perm2_type), reason
            for j, (access, reason) in enumerate(expect_resolved2):
                expect_resolved2[j] = PermissionSet(perm_name, access, Scope.RECURSIVE, perm2_type), reason
            for j, (access, reason) in enumerate(expect_effective2):
                expect_effective2[j] = PermissionSet(perm_name, access, Scope.MATCH, perm_effect), reason
            for perm in undef_perms:
                perm_reason = (PermissionSet(perm, p_D, Scope.MATCH, perm_effect), PERMISSION_REASON_DEFAULT)
                expect_effective2.append(perm_reason)
            msg = "Test Case #{} (service)".format(i + 1)
            self.create_validate_permissions(u_n, svc_id, None, None, None, None,  # pre-created, only validate
                                             expect_inherited1, expect_resolved1, expect_effective1, error_prefix=msg)
            msg = "Test Case #{} (resource)".format(i + 1)
            self.create_validate_permissions(u_n, res_id, None, None, None, None,  # pre-created, only validate
                                             expect_inherited2, expect_resolved2, expect_effective2, error_prefix=msg)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_PERMISSIONS
    @runner.MAGPIE_TEST_FUNCTIONAL
    def test_GetUserResourcePermissions_EffectivePermissions_ScopedHierarchyResolution(self):
        """
        Validates that :term:`Effective Permission` resolution works when scoped subsets of :term:`Resource` have
        alternating :term:`Applied Permissions` with opposite :class:`Access` modifiers.

        The resolution of permissions should consider the *closest* scope to the targeted :term:`Resource`, but still
        consider higher priority :term:`User` or :term:`Group` when also defined.

        Legend::

            r: read
            A: allow
            D: deny
            R: recursive

        Specifically, following is evaluated::

            Resources                       | user permissions  | group permissions | effective resolution
            ================================+===================+==================+============================
            Service1                        |                   | r-A-R            | r-A
                Resource1                   |                   |                  | r-A   ^ scope-1
                    Resource2               |                   | r-D-R            | r-D
                        Resource3           |                   |                  | r-D   ^ scope-2
                            Resource4       |                   | r-A-R            | r-A
                                Resource5   |                   |                  | r-A   ^ scope-3
            --------------------------------+-------------------+------------------+----------------------------
            Service2                        | r-A-R             |                  | r-A
                Resource6                   |                   |                  | r-A   ^ scope-1
                    Resource7               | r-D-R             |                  | r-D
                        Resource8           |                   |                  | r-D   ^ scope-2
                            Resource9       | r-A-R             |                  | r-A
                                Resource10  |                   |                  | r-A   ^ scope-3
            --------------------------------+-------------------+------------------+----------------------------
            Service3                        |                   | r-A-R            | r-A (via group)
                Resource11                  |                   |                  | r-A (via group)  ^ scope-1
                    Resource12              | r-D-R             |                  | r-D (via user)
                        Resource13          |                   | r-D-R            | r-D (via user)   ^ scope-2
                            Resource14      | r-A-R             | must ignore this | r-A (via user) (not group-denied!)
                                Resource15  |                   | scope user>group | r-A (via user)   ^ scope-3
        """
        utils.warn_version(self, "effective permissions resolution with scoped priorities", "3.5", skip=True)

        # setup user/group and services/resources
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)  # auto-member of test-group
        test1_ids = utils.TestSetup.create_TestServiceResourceTree(self, resource_depth=5, override_service_name="svc1")
        svc1_id, res1_id, res2_id, res3_id, res4_id, res5_id = test1_ids
        test2_ids = utils.TestSetup.create_TestServiceResourceTree(self, resource_depth=5, override_service_name="svc2")
        svc2_id, res6_id, res7_id, res8_id, res9_id, res10_id = test2_ids
        test3_ids = utils.TestSetup.create_TestServiceResourceTree(self, resource_depth=5, override_service_name="svc3")
        svc3_id, res11_id, res12_id, res13_id, res14_id, res15_id = test3_ids

        # setup permissions
        perm_name = self.test_service_resource_perms[0]
        rAR = PermissionSet(perm_name, Access.ALLOW, Scope.RECURSIVE)                           # noqa
        rDR = PermissionSet(perm_name, Access.DENY, Scope.RECURSIVE)                            # noqa
        rAE = PermissionSet(perm_name, Access.ALLOW, Scope.MATCH, PermissionType.EFFECTIVE)     # noqa
        rDE = PermissionSet(perm_name, Access.DENY, Scope.MATCH, PermissionType.EFFECTIVE)      # noqa
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=svc1_id, override_permission=rAR)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=res2_id, override_permission=rDR)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=res4_id, override_permission=rAR)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=svc2_id, override_permission=rAR)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=res7_id, override_permission=rDR)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=res9_id, override_permission=rAR)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=svc3_id, override_permission=rAR)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=res12_id, override_permission=rDR)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=res13_id, override_permission=rDR)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=res14_id, override_permission=rAR)

        # test
        combinations = [
            (svc1_id, rAE), (res1_id, rAE), (res2_id, rDE), (res3_id, rDE), (res4_id, rAE), (res5_id, rAE),
            (svc2_id, rAE), (res6_id, rAE), (res7_id, rDE), (res8_id, rDE), (res9_id, rAE), (res10_id, rAE),
            (svc3_id, rAE), (res11_id, rAE), (res12_id, rDE), (res13_id, rDE), (res14_id, rAE), (res15_id, rAE),
        ]
        for i, (res_id, perm_effective) in enumerate(combinations):
            path = "/users/{}/resources/{}/permissions?effective=true".format(self.test_user_name, res_id)
            resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
            body = utils.check_response_basic_info(resp, 200)
            perm = body["permissions"][0]
            perm.pop("reason", None)  # ignore post magpie-3.5 'reason'
            utils.check_val_equal(perm, perm_effective.json(), msg="Test Case #{}".format(i + 1))

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_PERMISSIONS
    @runner.MAGPIE_TEST_FUNCTIONAL
    def test_GetUserResourcePermissions_EffectivePermissions_MatchWithinRecursiveResolution(self):
        """
        Validates resolution of :term:`Effective Resolution` works when :term:`Permission` with :attr:`Scope.MATCH` is
        defined *within* a scope where a :term:`Permission` with :attr:`Scope.RECURSIVE` exists.

        Legend::

            r: read
            A: allow
            D: deny
            R: recursive

        Specifically, following is evaluated::

            Resources                       | group permissions | effective resolution
            ================================+===================+========================================
            Service                         | r-A-R             | r-A   recursive scope all the way down
                Resource1                   |                   | r-A
                    Resource2               | r-D-M             | r-D   no effect on scope above/under, only on it
                        Resource3           |                   | r-A
        """
        utils.warn_version(self, "effective permissions resolution with deny", "3.0", skip=True)

        # setup user/group and services/resources
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)  # auto-member of test-group
        svc_id, res1_id, res2_id, res3_id = utils.TestSetup.create_TestServiceResourceTree(self, resource_depth=3)
        # setup permissions
        perm_name = self.test_service_resource_perms[0]
        rAR = PermissionSet(perm_name, Access.ALLOW, Scope.RECURSIVE)                           # noqa
        rDM = PermissionSet(perm_name, Access.DENY, Scope.MATCH)                                # noqa
        rAE = PermissionSet(perm_name, Access.ALLOW, Scope.MATCH, PermissionType.EFFECTIVE)     # noqa
        rDE = PermissionSet(perm_name, Access.DENY, Scope.MATCH, PermissionType.EFFECTIVE)      # noqa
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=svc_id, override_permission=rAR)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=res2_id, override_permission=rDM)
        # test
        for res_id, perm_effective in zip([svc_id, res1_id, res2_id, res3_id], [rAE, rAE, rDE, rAE]):
            path = "/users/{}/resources/{}/permissions?effective=true".format(self.test_user_name, res_id)
            resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
            body = utils.check_response_basic_info(resp, 200)
            perm = body["permissions"][0]
            perm.pop("reason", None)  # ignore post magpie-3.5 'reason'
            utils.check_val_equal(perm, perm_effective.json())

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_PERMISSIONS
    @runner.MAGPIE_TEST_FUNCTIONAL
    def test_GetUserResourcePermissions_EffectiveResolution(self):
        """
        Test effective resolution of permissions.

        Validates combinations of user/group inheritance combined with allow/deny and match/recursive modifiers.

        All resolved effective permissions are scoped as :attr:`Scope.MATCH` since they target a specific resource
        with pre-computed recursive resource tree inheritance. They should also have :attr:`PermissionType.EFFECTIVE`
        and the corresponding :class:`Scope` value whether the permission was set or not for the resolved groups/user.

        Legend::

            r: read
            w: write
            A: allow
            D: deny
            M: match
            R: recursive

        Permissions::

            resources hierarchy       | applied (user)  | applied (group) | effective (reason/importance)
            ==========================+=================+=================+============================================
            Service1                  | (r-A-M)         |                 | r-A, w-D  (default)
                Resource1             |         (w-A-M) | (r-A-R)         | r-A, w-A
                    Resource2         | (r-D-M)         | (r-D-R)         | r-D, w-D  (default + group-res2)
                        Resource3     |         (w-A-M) |                 | r-D, w-A  (group-res2)
            Service2                  |                 |                 | r-D, w-D  (default)
                Resource4             |         (w-A-M) |         (w-D-R) | r-D, w-A  (user > group)
                    Resource5         | (r-A-R)         | (r-D-M)         | r-A, w-D  (user > group)
                        Resource6     |         (w-A-M) |                 | r-A. w-A  (user > group)
            Service3                  |         (w-D-M) |         (w-A-R) | r-D, w-D  (user > group)
                Resource7             |                 |                 | r-D, w-A  (group-svc3)
                    Resource8         |                 |         (w-D-R) | r-D, w-D  (revert group-svc3)
                        Resource9     |         (w-A-R) |                 | r-D, w-A  (user > group, revert group-res8)
        """
        utils.warn_version(self, "effective permissions resolution with deny", "3.0", skip=True)

        # create user/group and services/resources
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        svc1_name = "Service1-unittest-effective-permissions"
        svc2_name = "Service2-unittest-effective-permissions"
        svc3_name = "Service3-unittest-effective-permissions"
        for svc_name in [svc1_name, svc2_name, svc3_name]:
            utils.TestSetup.delete_TestService(self, override_service_name=svc_name)
        body = utils.TestSetup.create_TestService(self, override_service_name=svc1_name)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body, full_detail=True)
        svc1_id = info["resource_id"]
        body = utils.TestSetup.create_TestService(self, override_service_name=svc2_name)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body, full_detail=True)
        svc2_id = info["resource_id"]
        body = utils.TestSetup.create_TestService(self, override_service_name=svc3_name)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body, full_detail=True)
        svc3_id = info["resource_id"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=svc1_id, override_resource_name="Resource1")
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res1_id, res1_name = info["resource_id"], info["resource_name"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=res1_id, override_resource_name="Resource2")
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res2_id, res2_name = info["resource_id"], info["resource_name"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=res2_id, override_resource_name="Resource3")
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res3_id, res3_name = info["resource_id"], info["resource_name"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=svc2_id, override_resource_name="Resource4")
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res4_id, res4_name = info["resource_id"], info["resource_name"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=res4_id, override_resource_name="Resource5")
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res5_id, res5_name = info["resource_id"], info["resource_name"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=res5_id, override_resource_name="Resource6")
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res6_id, res6_name = info["resource_id"], info["resource_name"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=svc3_id, override_resource_name="Resource7")
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res7_id, res7_name = info["resource_id"], info["resource_name"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=res7_id, override_resource_name="Resource8")
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res8_id, res8_name = info["resource_id"], info["resource_name"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=res8_id, override_resource_name="Resource9")
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res9_id, res9_name = info["resource_id"], info["resource_name"]

        # apply permissions
        rAR = PermissionSet(Permission.READ, Access.ALLOW, Scope.RECURSIVE)     # noqa
        rAM = PermissionSet(Permission.READ, Access.ALLOW, Scope.MATCH)         # noqa
        rDR = PermissionSet(Permission.READ, Access.DENY, Scope.RECURSIVE)      # noqa
        rDM = PermissionSet(Permission.READ, Access.DENY, Scope.MATCH)          # noqa
        wAR = PermissionSet(Permission.WRITE, Access.ALLOW, Scope.RECURSIVE)    # noqa
        wAM = PermissionSet(Permission.WRITE, Access.ALLOW, Scope.MATCH)        # noqa
        wDR = PermissionSet(Permission.WRITE, Access.DENY, Scope.RECURSIVE)     # noqa
        wDM = PermissionSet(Permission.WRITE, Access.DENY, Scope.MATCH)         # noqa
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=svc1_id, override_permission=rAM)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=res1_id, override_permission=wAM)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=res1_id, override_permission=rAR)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=res2_id, override_permission=rDM)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=res2_id, override_permission=rDR)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=res3_id, override_permission=wAM)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=res4_id, override_permission=wAM)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=res4_id, override_permission=wDR)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=res5_id, override_permission=rAR)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=res5_id, override_permission=rDM)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=res6_id, override_permission=wAM)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=svc3_id, override_permission=wDM)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=svc3_id, override_permission=wAR)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=res8_id, override_permission=wDR)
        utils.TestSetup.create_TestUserResourcePermission(self, override_resource_id=res9_id, override_permission=wAR)

        def eval_perm_effective(res_name, res_id, perm, access):  # type: (str, int, Permission, Access) -> None
            path = "/users/{}/resources/{}/permissions?effective=true".format(self.test_user_name, res_id)
            resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
            body = utils.check_response_basic_info(resp, 200)  # noqa
            permissions = body["permissions"]
            utils.check_val_not_equal(len(permissions), 0)
            scope = Scope.MATCH.value
            msg = "Effective permission '{}' on resource '{}' expected '{}'.".format(perm.value, res_name, access.value)
            for obj in permissions:  # type: PermissionDict
                if Permission.get(obj["name"]) != perm:
                    continue
                utils.check_val_equal(Access.get(obj["access"]), access, msg=msg)
                utils.check_val_equal(obj["scope"], scope, msg="Resolved effective permission is always 'match'.")
                utils.check_val_equal(PermissionType.get(obj["type"]), PermissionType.EFFECTIVE, msg=msg)
                return  # validated
            raise AssertionError("{} Could not find it within response permissions: {}.".format(msg, permissions))

        # test
        eval_perm_effective(svc1_name, svc1_id, Permission.READ, Access.ALLOW)
        eval_perm_effective(svc1_name, svc1_id, Permission.WRITE, Access.DENY)
        eval_perm_effective(res1_name, res1_id, Permission.READ, Access.ALLOW)
        eval_perm_effective(res1_name, res1_id, Permission.WRITE, Access.ALLOW)
        eval_perm_effective(res2_name, res2_id, Permission.READ, Access.DENY)
        eval_perm_effective(res2_name, res2_id, Permission.WRITE, Access.DENY)
        eval_perm_effective(res3_name, res3_id, Permission.READ, Access.DENY)
        eval_perm_effective(res3_name, res3_id, Permission.WRITE, Access.ALLOW)
        eval_perm_effective(svc2_name, svc2_id, Permission.READ, Access.DENY)
        eval_perm_effective(svc2_name, svc2_id, Permission.WRITE, Access.DENY)
        eval_perm_effective(res4_name, res4_id, Permission.READ, Access.DENY)
        eval_perm_effective(res4_name, res4_id, Permission.WRITE, Access.ALLOW)
        eval_perm_effective(res5_name, res5_id, Permission.READ, Access.ALLOW)
        eval_perm_effective(res5_name, res5_id, Permission.WRITE, Access.DENY)
        eval_perm_effective(res6_name, res6_id, Permission.READ, Access.ALLOW)
        eval_perm_effective(res6_name, res6_id, Permission.WRITE, Access.ALLOW)
        eval_perm_effective(svc3_name, svc3_id, Permission.READ, Access.DENY)
        eval_perm_effective(svc3_name, svc3_id, Permission.WRITE, Access.DENY)
        eval_perm_effective(res7_name, res7_id, Permission.READ, Access.DENY)
        eval_perm_effective(res7_name, res7_id, Permission.WRITE, Access.ALLOW)
        eval_perm_effective(res8_name, res8_id, Permission.READ, Access.DENY)
        eval_perm_effective(res8_name, res8_id, Permission.WRITE, Access.DENY)
        eval_perm_effective(res9_name, res9_id, Permission.READ, Access.DENY)
        eval_perm_effective(res9_name, res9_id, Permission.WRITE, Access.ALLOW)

    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_GROUPS
    def test_GetLoggedUserGroups(self):
        path = "/users/{}/groups".format(get_constant("MAGPIE_LOGGED_USER"))
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("group_names", body)
        utils.check_val_type(body["group_names"], list)
        utils.check_val_is_in(get_constant("MAGPIE_ADMIN_GROUP"), body["group_names"])

    def setup_UniquePermissionsForEach_UserGroupServiceResource(self):
        """
        Setups a new user, a new group, a new service and a new child resource of this service. The only member of the
        new group is the new user.

        For each variation of the created (user/group, service/resource), creates an unique permission.
        The user and group don't have any other permission than the ones above.

        Returns a tuple of all employed and generated information above.
        """
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        svc_type = ServiceNCWMS2.service_type
        res_type = Directory.resource_type_name
        utils.TestSetup.create_TestService(self, override_service_type=svc_type)
        body = utils.TestSetup.create_TestServiceResource(self, override_resource_type=res_type)
        res_id = body["resource"]["resource_id"]
        all_perms = deepcopy(SERVICE_TYPE_DICT[svc_type].permissions)
        # different permissions on each resource to ensure proper resolution occurs
        perm_svc_usr = all_perms.pop().value
        perm_svc_grp = all_perms.pop().value
        perm_res_usr = all_perms.pop().value
        perm_res_grp = all_perms.pop().value
        utils.check_val_equal(len({perm_svc_usr, perm_svc_grp, perm_res_usr, perm_res_grp}), 4,
                              msg="All permissions must be different to properly evaluate test responses.")

        # add permission on direct service for user
        path = "/users/{usr}/services/{svc}/permissions".format(usr=self.test_user_name, svc=self.test_service_name)
        data = {"permission_name": perm_svc_usr}
        resp = utils.test_request(self, "POST", path, headers=self.json_headers, cookies=self.cookies, data=data)
        utils.check_response_basic_info(resp, 201, expected_method="POST")

        # add permission on direct service for group
        path = "/groups/{grp}/services/{svc}/permissions".format(grp=self.test_group_name, svc=self.test_service_name)
        data = {"permission_name": perm_svc_grp}
        resp = utils.test_request(self, "POST", path, headers=self.json_headers, cookies=self.cookies, data=data)
        utils.check_response_basic_info(resp, 201, expected_method="POST")

        # add permission on service resource for user
        path = "/users/{usr}/resources/{res}/permissions".format(usr=self.test_user_name, res=res_id)
        data = {"permission_name": perm_res_usr}
        resp = utils.test_request(self, "POST", path, headers=self.json_headers, cookies=self.cookies, data=data)
        utils.check_response_basic_info(resp, 201, expected_method="POST")

        # add permission on service resource for group
        path = "/groups/{grp}/resources/{res}/permissions".format(grp=self.test_group_name, res=res_id)
        data = {"permission_name": perm_res_grp}
        resp = utils.test_request(self, "POST", path, headers=self.json_headers, cookies=self.cookies, data=data)
        utils.check_response_basic_info(resp, 201, expected_method="POST")

        return (perm_svc_usr, perm_svc_grp, perm_res_usr, perm_res_grp,
                self.test_user_name, self.test_group_name, self.test_service_name, svc_type, res_id)

    @runner.MAGPIE_TEST_USERS
    def test_GetUserResources_OnlyUserAndInheritedGroupPermissions(self):
        """
        Test that compares expected responses from both only direct user permission and with group inherited
        permissions, as this, for every known service-type.

        .. seealso::
            - :meth:`Interface_MagpieAPI_AdminAuth.setup_UniquePermissionsForEach_UserGroupServiceResource`
        """
        utils.warn_version(self, "inherited permissions", "0.7.4", skip=True)
        values = self.setup_UniquePermissionsForEach_UserGroupServiceResource()
        perm_svc_usr, perm_svc_grp, perm_res_usr, perm_res_grp, usr_name, _, svc_name, svc_type, res_id = values

        # with or without inherit flag, "other" services and resources should all have no permission
        service_types = utils.get_service_types_for_version(self.version)
        service_type_no_perm = set(service_types) - {svc_type}  # type: Set[Str]
        utils.check_val_not_equal(len(service_type_no_perm), 0,
                                  msg="Cannot evaluate response values with insufficient service types.")
        for query in ["", "?inherit=true"]:
            path = "/users/{usr}/resources{q}".format(usr=usr_name, q=query)
            resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies, timeout=20)
            body = utils.check_response_basic_info(resp, 200, expected_method="GET")
            utils.check_val_is_in("resources", body)
            # Starting with 1.4.0, users are automatically members of anonymous group, and therefore
            # inherit their permissions. Find the number of anonymous-only permissions, there shouldn't be any other.
            resources_anonymous_body = {}
            if TestVersion(self.version) >= TestVersion("1.4.0") and query:
                path = "/groups/{grp}/resources".format(grp=get_constant("MAGPIE_ANONYMOUS_GROUP"))
                resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
                resources_anonymous_body = utils.check_response_basic_info(resp, 200, expected_method="GET")
            # validation
            for svc_type_no_perm in service_type_no_perm:
                svc_type_body = body["resources"][svc_type_no_perm]  # type: JSON
                svc_type_services_anonymous = resources_anonymous_body.get("resources", {}).get(svc_type_no_perm, {})
                for svc_name_no_perm in svc_type_body:
                    # remove inherited anonymous-only group resources and permissions (see above)
                    svc_anonymous = svc_type_services_anonymous.get(svc_name_no_perm, {})
                    svc_res_anonymous = svc_anonymous.get("resources", {})
                    svc_res_test_user = svc_type_body[svc_name_no_perm]["resources"]
                    svc_res_ids_only_user = set(svc_res_test_user) - set(svc_res_anonymous)
                    utils.check_val_equal(len(svc_res_ids_only_user), 0,
                                          msg="User should not have any permitted resource under the service")
                    svc_perms_anonymous = svc_anonymous.get("permission_names", [])
                    svc_perms_test_user = svc_type_body[svc_name_no_perm]["permission_names"]  # noqa
                    svc_perms_only_user = set(svc_perms_test_user) - set(svc_perms_anonymous)
                    utils.check_val_equal(len(svc_perms_only_user), 0,
                                          msg="User should not have any service permissions")

        # without inherit flag, only direct user permissions are visible on service and resource
        path = "/users/{usr}/resources".format(usr=usr_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies, timeout=20)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        test_service = body["resources"][svc_type][svc_name]  # type: JSON
        usr_svc_perms = utils.TestSetup.get_PermissionNames(self, perm_svc_usr)
        utils.check_all_equal(test_service["permission_names"], usr_svc_perms, any_order=True)
        utils.check_val_is_in(str(res_id), test_service["resources"])
        test_perms = test_service["resources"][str(res_id)]["permission_names"]  # noqa
        usr_res_perms = utils.TestSetup.get_PermissionNames(self, perm_res_usr)
        utils.check_all_equal(test_perms, usr_res_perms, any_order=True)

        # with inherit flag, both user and group permissions are visible on service and resource
        path = "/users/{usr}/resources?inherit=true".format(usr=usr_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies, timeout=20)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        test_service = body["resources"][svc_type][svc_name]
        usr_grp_svc_perms = utils.TestSetup.get_PermissionNames(self, [perm_svc_usr, perm_svc_grp])
        utils.check_all_equal(test_service["permission_names"], usr_grp_svc_perms, any_order=True)
        utils.check_val_is_in(str(res_id), test_service["resources"])
        usr_res_perms = test_service["resources"][str(res_id)]["permission_names"]  # noqa
        expect_perms = utils.TestSetup.get_PermissionNames(self, [perm_res_usr, perm_res_grp])
        utils.check_all_equal(usr_res_perms, expect_perms, any_order=True)

    @runner.MAGPIE_TEST_USERS
    def test_GetUserResources_Inherited_format(self):
        utils.warn_version(self, "inherited resource permissions", "0.7.4", skip=True)
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        svc_perm = SERVICE_TYPE_DICT[self.test_service_type].permissions[-1].value
        res_perms = SERVICE_TYPE_DICT[self.test_service_type].get_resource_permissions(self.test_resource_type)
        res_perm1 = res_perms[0].value
        res_perm2 = res_perms[-1].value
        body = utils.TestSetup.create_TestService(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        svc_id = info["resource_id"]
        utils.TestSetup.create_TestUserResourcePermission(self, resource_info=info, override_permission=svc_perm)
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=svc_id)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res1_id = info["resource_id"]
        utils.TestSetup.create_TestUserResourcePermission(self, resource_info=info, override_permission=res_perm1)
        utils.TestSetup.create_TestGroupResourcePermission(self, resource_info=info, override_permission=res_perm2)
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=res1_id)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res2_id = info["resource_id"]
        utils.TestSetup.create_TestGroupResourcePermission(self, resource_info=info, override_permission=res_perm2)
        if TestVersion(self.version) >= TestVersion("0.7.4"):
            path = "/users/{}/resources?inherit=true".format(self.test_user_name)
        else:
            # deprecated as of 0.7.4, removed in 2.0.0
            path = "/users/{}/inherited_resources".format(self.test_user_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies, timeout=20)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("resources", body)
        utils.check_val_type(body["resources"], dict)
        service_types = utils.get_service_types_for_version(self.version)
        utils.check_all_equal(list(body["resources"]), service_types, any_order=True)
        for svc_type in body["resources"]:
            for svc in body["resources"][svc_type]:  # type: Str
                svc_dict = body["resources"][svc_type][svc]  # type: JSON
                # cannot blindly check permission values for all services since user could receive pre-existing
                # services inherited permissions from pre-defined anonymous group
                utils.TestSetup.check_ServiceFormat(self, svc_dict, has_private_url=False, skip_permissions=True)

        # validate permissions inherited on new test service/resources (ie: guaranteed no anonymous permissions)
        svc = body["resources"][self.test_service_type][self.test_service_name]  # type: JSON
        svc_perms = utils.TestSetup.get_PermissionNames(self, svc_perm)
        utils.check_all_equal(svc["permission_names"], svc_perms, any_order=True)  # direct user permission
        res1 = svc["resources"][str(res1_id)]  # type: JSON
        res1_perms = utils.TestSetup.get_PermissionNames(self, [res_perm1, res_perm2])  # user+group inherited
        utils.check_all_equal(res1["permission_names"], res1_perms, any_order=True)
        res2 = res1["children"][str(res2_id)]  # type: JSON
        res2_perms = utils.TestSetup.get_PermissionNames(self, res_perm2)  # only group inherited permission
        utils.check_all_equal(res2["permission_names"], res2_perms, any_order=True)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    def test_GetUserResources_Filtered(self):
        """
        Validate that admin-only operation is allowed for admin-user that requests filtered view.

        .. seealso::
            Use cases with non-filtered views covered in:
              - :meth:`Interface_MagpieAPI_AdminAuth.setup_UniquePermissionsForEach_UserGroupServiceResource`
              - :meth:`Interface_MagpieAPI_AdminAuth.test_GetUserResources_OnlyUserAndInheritedGroupPermissions`

            Use case for non-admin user:
              - :meth:`Interface_MagpieAPI_UsersAuth.test_GetUserResources_FilteredIgnoredForNonAdmin`
        :return:
        """
        utils.warn_version(self, "filtered user resource view for admin-only user", "2.0.0", skip=True)
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res_id = info["resource_id"]
        perm = utils.TestSetup.create_TestUserResourcePermission(self, resource_info=info)
        res_perms = utils.TestSetup.get_PermissionNames(self, perm["permission_name"])
        # create another service without permission just to make sure it is not returned
        other_svc_name = "{}_service-filtered-user-resources".format(self.test_service_name)
        utils.TestSetup.delete_TestService(self, override_service_name=other_svc_name)
        utils.TestSetup.create_TestService(self, override_service_name=other_svc_name)

        path = "/users/{}/resources?filtered=true".format(self.test_user_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)  # type: JSON
        svc_types = utils.get_service_types_for_version(self.version)
        utils.check_all_equal(list(body["resources"]), svc_types, any_order=True, msg="All service types listed.")
        for svc_type in svc_types:
            services = body["resources"][svc_type]  # type: JSON
            if svc_type != self.test_service_type:
                utils.check_val_equal(services, {})
            else:
                utils.check_val_equal(list(services), [self.test_service_name], msg="other service must not be listed")
                svc = services[self.test_service_name]  # type: JSON
                utils.check_val_equal(svc["permission_names"], [], msg="No permission directly on service.")
                utils.check_val_is_in(str(res_id), svc["resources"])
                res = svc["resources"][str(res_id)]  # type: JSON
                utils.check_all_equal(res["permission_names"], res_perms, any_order=True)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_GetUserResources_ServicePermissionsResolved(self):
        """
        Validate fix of incorrect resolved permissions on top-most resource (aka service) over multiple groups.

        Multiple permissions over groups where all returned instead of being combined as specified by ``resolve`` query.
        For sanity check, also validate similar resolved permissions are reported correctly for children resource.

        Finally, validate that both endpoints ``GET /users/{}/resources`` (full hierarchy)
        and ``GET /users/{}/resources/{}/permissions`` (individual entries) report equivalent results
        for respective services and resources.

        .. seealso::
            - :meth:`test_GetUserServices_ServicePermissionsResolved`
              (similar result, but without nested resource tree, only service-level returned)
        """
        utils.warn_version(self, "user service resources permissions resolved fix", "3.16.0", skip=True)

        anonymous = get_constant("MAGPIE_ANONYMOUS_GROUP")
        grp1_info = utils.TestSetup.create_TestGroup(self, self.test_group_name + "-1", override_exist=True)
        grp2_info = utils.TestSetup.create_TestGroup(self, self.test_group_name + "-2", override_exist=True)
        grp1_name = grp1_info["group"]["group_name"]
        grp2_name = grp2_info["group"]["group_name"]
        user_info = utils.TestSetup.create_TestUser(self, override_group_name=anonymous, override_exist=True)
        user_name = user_info["user"]["user_name"]
        utils.TestSetup.assign_TestUserGroup(self, override_user_name=user_name, override_group_name=grp1_name)
        utils.TestSetup.assign_TestUserGroup(self, override_user_name=user_name, override_group_name=grp2_name)

        svc1_name = "test-service-1"
        svc1_id, res1_id = utils.TestSetup.create_TestServiceResourceTree(
            self, override_service_name=svc1_name, resource_depth=1, override_exist=True
        )
        svc2_name = "test-service-2"
        svc2_id, res2_id = utils.TestSetup.create_TestServiceResourceTree(
            self, override_service_name=svc2_name, resource_depth=1, override_exist=True
        )
        svc3_name = "test-service-3"
        svc3_id, res3_id = utils.TestSetup.create_TestServiceResourceTree(
            self, override_service_name=svc3_name, resource_depth=1, override_exist=True
        )

        # setup test permissions
        #                 | User  | Group1 | Group2 | Anonymous | Resolved (reason)
        # ----------------+-------+--------+--------+-----------+-------------------
        #   [svc1]        | r-A-R |        | r-A-R  | r-D-R     | r-A-R (user)
        #      [res1]     | r-A-R |        | r-D-R  | r-D-R     | r-A-R (user)
        #   [svc2]        |       |        | r-A-R  | r-D-R     | r-A-R (group2)
        #      [res2]     |       |        | r-D-R  | r-A-R     | r-D-R (group2)
        #   [svc3]        |       | r-A-R  | r-D-R  |           | r-D-R (group2)
        #      [res3]     |       | r-D-R  | r-A-R  |           | r-D-R (group1)
        perm = Permission.READ
        rAR = PermissionSet(perm, Access.ALLOW, Scope.RECURSIVE)  # noqa
        rDR = PermissionSet(perm, Access.DENY, Scope.RECURSIVE)   # noqa
        utils.TestSetup.create_TestUserResourcePermission(
            self, override_user_name=user_name, override_resource_id=svc1_id, override_permission=rAR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp2_name, override_resource_id=svc1_id, override_permission=rAR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=anonymous, override_resource_id=svc1_id, override_permission=rDR
        )
        utils.TestSetup.create_TestUserResourcePermission(
            self, override_user_name=user_name, override_resource_id=res1_id, override_permission=rAR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp2_name, override_resource_id=res1_id, override_permission=rDR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=anonymous, override_resource_id=res1_id, override_permission=rDR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp2_name, override_resource_id=svc2_id, override_permission=rAR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=anonymous, override_resource_id=svc2_id, override_permission=rDR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp2_name, override_resource_id=res2_id, override_permission=rDR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=anonymous, override_resource_id=res2_id, override_permission=rAR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp1_name, override_resource_id=svc3_id, override_permission=rAR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp2_name, override_resource_id=svc3_id, override_permission=rDR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp1_name, override_resource_id=res3_id, override_permission=rDR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp2_name, override_resource_id=res3_id, override_permission=rAR
        )

        rAR_direct = PermissionSet(perm, Access.ALLOW, Scope.RECURSIVE, PermissionType.DIRECT)      # noqa
        rAR_inherit = PermissionSet(perm, Access.ALLOW, Scope.RECURSIVE, PermissionType.INHERITED)  # noqa
        rDR_inherit = PermissionSet(perm, Access.DENY, Scope.RECURSIVE, PermissionType.INHERITED)   # noqa

        # verify equal but also matching reasons to ensure resolution is not just by chance of duplicate permissions
        def check_equal_perms(perm_resp_json, perm_test, reason_info):
            # type: (JSON, PermissionSet, JSON) -> JSON
            utils.check_val_equal(len(perm_resp_json["permissions"]), 1)
            perm_resp_json = perm_resp_json["permissions"][0]
            reason_type = "user" if perm_test.type == PermissionType.DIRECT else "group"
            reason_name = reason_info[reason_type]["{}_name".format(reason_type)]
            reason_id = reason_info[reason_type]["{}_id".format(reason_type)]
            perm_test.reason = "{}:{}:{}".format(reason_type, reason_id, reason_name)
            utils.check_val_equal(perm_resp_json, perm_test.json())
            return perm_resp_json

        resolve_query = "resolve=true"
        svc1_perm_body = utils.TestSetup.check_GetUserResourcePermissions(self, user_name, svc1_id, query=resolve_query)
        svc1_perm_json = check_equal_perms(svc1_perm_body, rAR_direct, user_info)
        res1_perm_body = utils.TestSetup.check_GetUserResourcePermissions(self, user_name, res1_id, query=resolve_query)
        res1_perm_json = check_equal_perms(res1_perm_body, rAR_direct, user_info)
        svc1_tree_body = utils.TestSetup.check_GetUserResources(self, user_name, query=resolve_query)
        svc1_tree_body = svc1_tree_body["resources"][self.test_service_type][svc1_name]  # noqa  # type: JSON
        svc1_tree_json = check_equal_perms(svc1_tree_body, rAR_direct, user_info)  # noqa
        res1_tree_body = svc1_tree_body["resources"][str(res1_id)]  # noqa  # type: JSON
        res1_tree_json = check_equal_perms(res1_tree_body, rAR_direct, user_info)  # noqa
        utils.check_val_equal(svc1_perm_json, svc1_tree_json)
        utils.check_val_equal(res1_perm_json, res1_tree_json)

        svc2_perm_body = utils.TestSetup.check_GetUserResourcePermissions(self, user_name, svc2_id, query=resolve_query)
        svc2_perm_json = check_equal_perms(svc2_perm_body, rAR_inherit, grp2_info)
        res2_perm_body = utils.TestSetup.check_GetUserResourcePermissions(self, user_name, res2_id, query=resolve_query)
        res2_perm_json = check_equal_perms(res2_perm_body, rDR_inherit, grp2_info)
        svc2_tree_body = utils.TestSetup.check_GetUserResources(self, user_name, query=resolve_query)
        svc2_tree_body = svc2_tree_body["resources"][self.test_service_type][svc2_name]  # noqa  # type: JSON
        svc2_tree_json = check_equal_perms(svc2_tree_body, rAR_inherit, grp2_info)  # noqa
        res2_tree_body = svc2_tree_body["resources"][str(res2_id)]  # noqa  # type: JSON
        res2_tree_json = check_equal_perms(res2_tree_body, rDR_inherit, grp2_info)  # noqa
        utils.check_val_equal(svc2_perm_json, svc2_tree_json)
        utils.check_val_equal(res2_perm_json, res2_tree_json)

        svc3_perm_body = utils.TestSetup.check_GetUserResourcePermissions(self, user_name, svc3_id, query=resolve_query)
        svc3_perm_json = check_equal_perms(svc3_perm_body, rDR_inherit, grp2_info)
        res3_perm_body = utils.TestSetup.check_GetUserResourcePermissions(self, user_name, res3_id, query=resolve_query)
        res3_perm_json = check_equal_perms(res3_perm_body, rDR_inherit, grp1_info)
        svc3_tree_body = utils.TestSetup.check_GetUserResources(self, user_name, query=resolve_query)
        svc3_tree_body = svc3_tree_body["resources"][self.test_service_type][svc3_name]  # noqa  # type: JSON
        svc3_tree_json = check_equal_perms(svc3_tree_body, rDR_inherit, grp2_info)  # noqa
        res3_tree_body = svc3_tree_body["resources"][str(res3_id)]  # noqa  # type: JSON
        res3_tree_json = check_equal_perms(res3_tree_body, rDR_inherit, grp1_info)  # noqa
        utils.check_val_equal(svc3_perm_json, svc3_tree_json)
        utils.check_val_equal(res3_perm_json, res3_tree_json)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_GetUserResources_FilteredServiceTypes(self):
        """
        Validate only service types the user has permissions on underlying resources are listed.

        Contrary to ``GET /users/{}/services`` endpoint, where only service-types where some permissions exist are
        listed, ``GET /users/{}/resources`` always return all available services for all types with limited public
        information by default.

        When requesting ``type``, only requested types will be listed instead of all possible ones, but all existing
        resources (services) for each requested type will all be listed, since applied permissions are returned.

        .. seealso::
            :meth:`test_GetUserServices_FilteredServiceTypes`
        """
        utils.warn_version(self, "user service-type filter query", "3.16.0", skip=True)

        utils.TestSetup.create_TestGroup(self)
        user_body = utils.TestSetup.create_TestUser(self, override_exist=True)
        user_info = utils.TestSetup.get_UserInfo(self, user_body)
        svc1_type = ServiceAPI.service_type
        svc1_name = "test-service-1"
        svc2_type = ServiceTHREDDS.service_type
        svc2_name = "test-service-2"
        svc3_type = ServiceNCWMS2.service_type
        svc3_name = "test-service-3"

        path = "/services/types/{}".format(svc1_type)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        all_svc1_names = set(body["services"][svc1_type])
        path = "/services/types/{}".format(svc2_type)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        all_svc2_names = set(body["services"][svc2_type])
        path = "/services/types/{}".format(svc3_type)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        all_svc3_names = set(body["services"][svc3_type])

        utils.TestSetup.create_TestService(
            self, override_exist=True, override_service_name=svc1_name, override_service_type=svc1_type
        )
        body = utils.TestSetup.create_TestService(
            self, override_exist=True, override_service_name=svc2_name, override_service_type=svc2_type
        )
        svc2_id = utils.TestSetup.get_ResourceInfo(self, body)["resource_id"]
        svc2_perm_name = Permission.BROWSE
        body = utils.TestSetup.create_TestService(
            self, override_exist=True, override_service_name=svc3_name, override_service_type=svc3_type
        )
        svc3_id = utils.TestSetup.get_ResourceInfo(self, body)["resource_id"]
        svc3_perm_name = Permission.GET_CAPABILITIES
        utils.TestSetup.create_TestUserResourcePermission(
            self, override_resource_id=svc2_id, override_permission=svc2_perm_name
        )
        utils.TestSetup.create_TestUserResourcePermission(
            self, override_resource_id=svc3_id, override_permission=svc3_perm_name
        )

        reason = "user:{user_id}:{user_name}".format(**user_info)
        svc2_perm = PermissionSet(svc2_perm_name, Access.ALLOW, Scope.RECURSIVE, PermissionType.DIRECT, reason=reason)

        svc3_perm = PermissionSet(svc3_perm_name, Access.ALLOW, Scope.RECURSIVE, PermissionType.DIRECT, reason=reason)

        path = "/users/{}/resources?type={}".format(self.test_user_name, svc1_type)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(set(body["resources"][svc1_type]) - all_svc1_names, {svc1_name})
        utils.check_val_not_in(svc2_type, body["resources"], msg="Service type not added since not requested.")
        utils.check_val_not_in(svc3_type, body["resources"], msg="Service type not added since not requested.")
        utils.check_val_equal(body["resources"][svc1_type][svc1_name]["permissions"], [])  # noqa

        path = "/users/{}/resources?type={}".format(self.test_user_name, svc2_type)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_not_in(svc1_type, body["resources"], msg="Service type not added since not requested.")
        utils.check_val_equal(set(body["resources"][svc2_type]) - all_svc2_names, {svc2_name})
        utils.check_val_not_in(svc3_type, body["resources"], msg="Service type not added since not requested.")
        svc2_perm_json = body["resources"][svc2_type][svc2_name]["permissions"]  # noqa
        utils.check_val_equal(len(svc2_perm_json), 1)
        utils.check_val_equal(svc2_perm_json[0], svc2_perm.json())

        path = "/users/{}/resources?type={},{}".format(self.test_user_name, svc2_type, svc3_type)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_not_in(svc1_type, body["resources"], msg="Service type not added since not requested.")
        utils.check_val_equal(set(body["resources"][svc2_type]) - all_svc2_names, {svc2_name})
        utils.check_val_equal(set(body["resources"][svc3_type]) - all_svc3_names, {svc3_name})
        svc2_perm_json = body["resources"][svc2_type][svc2_name]["permissions"]  # noqa
        svc3_perm_json = body["resources"][svc3_type][svc3_name]["permissions"]  # noqa
        utils.check_val_equal(len(svc2_perm_json), 1)
        utils.check_val_equal(svc2_perm_json[0], svc2_perm.json())
        utils.check_val_equal(len(svc3_perm_json), 1)
        utils.check_val_equal(svc3_perm_json[0], svc3_perm.json())

        path = "/users/{}/resources?type={},{},{}".format(self.test_user_name, svc1_type, svc2_type, svc3_type)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(set(body["resources"][svc1_type]) - all_svc1_names, {svc1_name})
        utils.check_val_equal(set(body["resources"][svc2_type]) - all_svc2_names, {svc2_name})
        utils.check_val_equal(set(body["resources"][svc3_type]) - all_svc3_names, {svc3_name})
        svc1_perm_json = body["resources"][svc1_type][svc1_name]["permissions"]  # noqa
        svc2_perm_json = body["resources"][svc2_type][svc2_name]["permissions"]  # noqa
        svc3_perm_json = body["resources"][svc3_type][svc3_name]["permissions"]  # noqa
        utils.check_val_equal(len(svc1_perm_json), 0)
        utils.check_val_equal(len(svc2_perm_json), 1)
        utils.check_val_equal(svc2_perm_json[0], svc2_perm.json())
        utils.check_val_equal(len(svc3_perm_json), 1)
        utils.check_val_equal(svc3_perm_json[0], svc3_perm.json())

    def setup_GetUserServices(self):
        # type: () -> Dict[Str, Union[Str, List[Str], JSON]]
        """
        Setup element structure for tests:

            - :meth:`test_GetUserServices`
            - :meth:`test_GetUserServices_Flatten`
            - :meth:`test_GetUserServices_Cascade`
            - :meth:`test_GetUserServices_Inherit`
            - :meth:`test_GetUserServices_InheritAndCascade`

        Permission structure to evaluate different hierarchy interactions::

            svc1            [user:  perm1]
            svc2            [group: perm1]
            svc3            [user:  perm1, group: perm2]
            svc4            <none>
                res1        [user:  perm1]
                res2        [group: perm1]
                res3        [user:  perm1, group: perm2]
            svc5            <none>
                res4        <none>
                    res5    [user:  perm1]
                    res6    [group: perm1]
                    res7    [user:  perm1, group: perm2]

        All service and resources are respectively of same type.
        Using default test user/group.
        """
        svc_perms = [p.value for p in SERVICE_TYPE_DICT[self.test_service_type].permissions]
        res_type = list(SERVICE_TYPE_DICT[self.test_service_type].resource_types_permissions)[0]
        res_perms = [p.value for p in SERVICE_TYPE_DICT[self.test_service_type].resource_types_permissions[res_type]]
        test_items = {
            "svc_perms": svc_perms,
            "svc_perm1": svc_perms[0],
            "svc_perm2": svc_perms[-1],
            "res_perms": res_perms,
            "res_perm1": res_perms[0],
            "res_perm2": res_perms[-1],
            "svc_names": [],
        }

        # create service/resource structure
        for i in range(1, 6):
            svc_name = "{}_get-user-services_{}".format(self.test_service_name, i)
            self.extra_service_names.add(svc_name)
            test_items["svc_names"].append(svc_name)
            test_items["svc{}_name".format(i)] = svc_name
            utils.TestSetup.delete_TestService(self, override_service_name=svc_name)
            svc_body = utils.TestSetup.create_TestService(self, override_service_name=svc_name)
            test_items["svc{}_info".format(i)] = utils.TestSetup.get_ResourceInfo(self, override_body=svc_body)
        svc4_id = test_items["svc4_info"]["resource_id"]
        for i in range(1, 4):
            res = "res{}".format(i)
            body = utils.TestSetup.create_TestResource(self, parent_resource_id=svc4_id, override_resource_name=res)
            test_items["{}_info".format(res)] = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        svc5_id = test_items["svc5_info"]["resource_id"]
        res4 = "res4"
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=svc5_id, override_resource_name=res4)
        test_items["{}_info".format(res4)] = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res4_id = test_items["res4_info"]["resource_id"]
        for i in range(5, 8):
            res = "res{}".format(i)
            body = utils.TestSetup.create_TestResource(self, parent_resource_id=res4_id, override_resource_name=res)
            test_items["{}_info".format(res)] = utils.TestSetup.get_ResourceInfo(self, override_body=body)

        # create permissions directly on services
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        body = utils.TestSetup.create_TestUserResourcePermission(
            self, resource_info=test_items["svc1_info"], override_permission=test_items["svc_perm1"]
        )
        test_items["svc1_usr_perms"] = [body["permission_name"]]
        body = utils.TestSetup.create_TestGroupResourcePermission(
            self, resource_info=test_items["svc2_info"], override_permission=test_items["svc_perm1"]
        )
        test_items["svc2_grp_perms"] = [body["permission_name"]]
        body = utils.TestSetup.create_TestUserResourcePermission(
            self, resource_info=test_items["svc3_info"], override_permission=test_items["svc_perm1"]
        )
        test_items["svc3_usr_perms"] = [body["permission_name"]]
        body = utils.TestSetup.create_TestGroupResourcePermission(
            self, resource_info=test_items["svc3_info"], override_permission=test_items["svc_perm2"]
        )
        test_items["svc3_grp_perms"] = [body["permission_name"]]
        # create permissions on immediate children resources
        test_items["svc4_usr_perms"] = []
        test_items["svc4_grp_perms"] = []
        body = utils.TestSetup.create_TestUserResourcePermission(
            self, resource_info=test_items["res1_info"], override_permission=test_items["res_perm1"]
        )
        test_items["res1_usr_perms"] = [body["permission_name"]]
        body = utils.TestSetup.create_TestGroupResourcePermission(
            self, resource_info=test_items["res2_info"], override_permission=test_items["res_perm1"]
        )
        test_items["res2_grp_perms"] = [body["permission_name"]]
        body = utils.TestSetup.create_TestUserResourcePermission(
            self, resource_info=test_items["res3_info"], override_permission=test_items["res_perm1"]
        )
        test_items["res3_usr_perms"] = [body["permission_name"]]
        body = utils.TestSetup.create_TestGroupResourcePermission(
            self, resource_info=test_items["res3_info"], override_permission=test_items["res_perm2"]
        )
        test_items["res3_grp_perms"] = [body["permission_name"]]
        # create permission on sub-children resources
        test_items["svc5_usr_perms"] = []
        test_items["svc5_grp_perms"] = []
        test_items["res4_usr_perms"] = []
        test_items["res4_grp_perms"] = []
        body = utils.TestSetup.create_TestUserResourcePermission(
            self, resource_info=test_items["res5_info"], override_permission=test_items["res_perm1"]
        )
        test_items["res5_usr_perms"] = [body["permission_name"]]
        body = utils.TestSetup.create_TestGroupResourcePermission(
            self, resource_info=test_items["res6_info"], override_permission=test_items["res_perm1"]
        )
        test_items["res6_grp_perms"] = [body["permission_name"]]
        body = utils.TestSetup.create_TestUserResourcePermission(
            self, resource_info=test_items["res7_info"], override_permission=test_items["res_perm1"]
        )
        test_items["res7_usr_perms"] = [body["permission_name"]]
        body = utils.TestSetup.create_TestGroupResourcePermission(
            self, resource_info=test_items["res7_info"], override_permission=test_items["res_perm2"]
        )
        test_items["res7_grp_perms"] = [body["permission_name"]]
        return test_items

    @runner.MAGPIE_TEST_USERS
    def test_GetUserServices(self):
        test_items = self.setup_GetUserServices()

        path = "/users/{}/services".format(self.test_user_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("services", body)
        services = body["services"]
        utils.check_val_type(services, dict)
        service_types = utils.get_service_types_for_version(self.version)
        # as of version 0.7.0, visible services depend on the connected user permissions,
        # so all services types not necessarily returned in the response
        if TestVersion(self.version) < TestVersion("0.7.0"):
            utils.check_all_equal(list(services), service_types, any_order=True)
        else:
            utils.check_all_equal(list(services), [self.test_service_type])
        # check format
        services = services[self.test_service_type]
        for svc_name in services:
            svc = services[svc_name]  # type: JSON
            utils.TestSetup.check_ServiceFormat(self, svc, has_children_resources=False, has_private_url=False,
                                                skip_permissions=True)  # check manually afterwards
        # check values - only services with direct user permissions should be listed
        expected_services = [test_items["svc1_name"], test_items["svc3_name"]]
        utils.check_all_equal(list(services), expected_services, any_order=True)
        svc1 = services[test_items["svc1_name"]]  # type: JSON
        svc3 = services[test_items["svc3_name"]]  # type: JSON
        svc1_perms = utils.TestSetup.get_PermissionNames(self, test_items["svc1_usr_perms"])
        svc3_perms = utils.TestSetup.get_PermissionNames(self, test_items["svc3_usr_perms"])
        utils.check_all_equal(svc1["permission_names"], svc1_perms, any_order=True)
        utils.check_all_equal(svc3["permission_names"], svc3_perms, any_order=True)

    @runner.MAGPIE_TEST_USERS
    def test_GetUserServices_Flatten(self):
        utils.warn_version(self, "flatten user services response format", "1.0.0", skip=True)
        flatten_query = "flatten" if TestVersion(self.version) >= TestVersion("2.0.0") else "list"
        test_items = self.setup_GetUserServices()

        path = "/users/{}/services?{}=true".format(self.test_user_name, flatten_query)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("services", body)
        utils.check_val_type(body["services"], list)
        utils.check_val_equal(len(body["services"]), 2, msg="services with direct user permissions expected")
        services = body["services"]  # type: List[JSON]
        for svc in services:
            utils.TestSetup.check_ServiceFormat(self, svc, has_children_resources=False, has_private_url=False,
                                                skip_permissions=True)  # specific permissions validated in other tests
        expected_services = [test_items["svc1_name"], test_items["svc3_name"]]
        utils.check_all_equal([svc["service_name"] for svc in services], expected_services, any_order=True)

        # check it still works with other flags
        # note: cannot test number of services and expected service names because of inherited from anonymous
        #       other tests will validate these use-cases, only check format here
        path_var = path + "&inherited=true&cascade=true"
        resp = utils.test_request(self, "GET", path_var, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("services", body)
        utils.check_val_type(body["services"], list)
        for svc in body["services"]:
            utils.TestSetup.check_ServiceFormat(self, svc, has_children_resources=False, has_private_url=False,
                                                skip_permissions=True)  # specific permissions validated in other tests

    @runner.MAGPIE_TEST_USERS
    def test_GetUserServices_Cascade(self):
        """
        Verify that all services which the user has :term:`Direct Permissions` on either the services themselves or one
        of their children resource at any level are returned.
        """
        utils.warn_version(self, "services with cascading permissions", "0.7.0", skip=True)
        test_items = self.setup_GetUserServices()

        path = "/users/{}/services?cascade=true".format(self.test_user_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("services", body)
        utils.check_val_type(body["services"], dict)
        utils.check_val_is_in(self.test_service_type, body["services"])
        utils.check_val_equal(len(body["services"]), 1,
                              msg="Only unique service-type using sub user-permissions should be listed.")
        services = body["services"][self.test_service_type]
        # since 'svc2' does not have any direct or children resource permission, it should not be returned
        utils.check_val_not_in(test_items["svc2_name"], services)
        expected_service_permissions = {
            # permission directly set on service, so services and their permissions should be listed
            test_items["svc1_name"]: test_items["svc1_usr_perms"],
            test_items["svc3_name"]: test_items["svc3_usr_perms"],
            # permission is on immediate children resource, so not listed, but service is shown
            test_items["svc4_name"]: test_items["svc4_usr_perms"],  # empty direct permissions
            # permission is on lower-level children resource, returned permissions are empty again but service listed
            test_items["svc5_name"]: test_items["svc5_usr_perms"],  # empty direct permissions
        }
        utils.check_all_equal(list(services), list(expected_service_permissions), any_order=True)
        for svc_name in services:
            svc = services[svc_name]  # type: JSON
            utils.TestSetup.check_ServiceFormat(self, svc, has_children_resources=False, has_private_url=False,
                                                override_permissions=expected_service_permissions[svc_name])

    @runner.MAGPIE_TEST_USERS
    def test_GetUserServices_Inherited(self):
        """
        Validate user services returned with group inheritance.

        .. note::
            Since other permissions could be attributed to anonymous group and that it cannot be removed,
            we cannot explicitly check all services returned when group inheritance is applied.
            Only check newly created service permissions.

        .. warning::
            Group inheritance query parameter existed before ``2.0.0``, but was not producing the correct result
            for children resources permissions (every :term:`Allowed Permission` was returned instead of
            user/group-specific :term:`Applied Permissions <Applied Permission>`).
        """
        utils.warn_version(self, "user service inheritance", "2.0.0", skip=True)
        resp = utils.test_request(self, "GET", "/services", headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        prior_services = body["services"][self.test_service_type]
        test_items = self.setup_GetUserServices()

        path = "/users/{}/services?inherited=true".format(self.test_user_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("services", body)
        utils.check_val_type(body["services"], dict)
        utils.check_val_is_in(self.test_service_type, body["services"],
                              msg=utils.json_msg(body, "service type should be visible for service with permissions"))
        services = body["services"][self.test_service_type]
        # services that have children resource permissions are not listed (no cascade flag)
        utils.check_val_not_in(test_items["svc4_name"], services)
        utils.check_val_not_in(test_items["svc5_name"], services)
        expected_service_permissions = {
            # permission directly set on service, so services and their permissions should be listed
            test_items["svc1_name"]: test_items["svc1_usr_perms"],
            test_items["svc2_name"]: test_items["svc2_grp_perms"],
            test_items["svc3_name"]: test_items["svc3_usr_perms"] + test_items["svc3_grp_perms"],
        }
        for svc_name in services:
            svc = services[svc_name]  # type: JSON
            # still check format of non-test services, otherwise also check newly created expected permissions
            if svc_name in prior_services:
                skip_perm = True
                perms = utils.null
            else:
                skip_perm = False
                perms = expected_service_permissions[svc_name]
            utils.TestSetup.check_ServiceFormat(self, svc, has_children_resources=False, has_private_url=False,
                                                skip_permissions=skip_perm, override_permissions=perms)

    @runner.MAGPIE_TEST_USERS
    def test_GetUserServices_CascadeAndInherited(self):
        """
        Validate user services returned with group inheritance and cascading search of their children resources.

        .. note::
            Since other permissions could be attributed to anonymous group and that it cannot be removed,
            we cannot explicitly check all services returned when group inheritance is applied.
            Only check newly created service permissions.

        .. warning::
            Group inheritance query parameter existed before ``2.0.0``, but was not producing the correct result
            for children resources permissions (every :term:`Allowed Permission` was returned instead of
            user/group-specific :term:`Applied Permissions <Applied Permission>`).
        """
        utils.warn_version(self, "user service inheritance", "2.0.0", skip=True)
        resp = utils.test_request(self, "GET", "/services", headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        prior_services = body["services"][self.test_service_type]
        test_items = self.setup_GetUserServices()

        path = "/users/{}/services?inherited=true".format(self.test_user_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("services", body)
        utils.check_val_type(body["services"], dict)
        utils.check_val_is_in(self.test_service_type, body["services"],
                              msg=utils.json_msg(body, "service type should be visible for service with permissions"))
        services = body["services"][self.test_service_type]
        expected_service_permissions = {
            # permission directly set on service, so services and their permissions should be listed
            test_items["svc1_name"]: test_items["svc1_usr_perms"],
            test_items["svc2_name"]: test_items["svc2_grp_perms"],
            test_items["svc3_name"]: test_items["svc3_usr_perms"] + test_items["svc3_grp_perms"],
            # permission is on children resource immediately under service, so not listed, but service is shown
            test_items["svc4_name"]: test_items["svc4_usr_perms"],  # empty direct permissions
            # permission is on lower-level children resource, returned permissions are empty again but service listed
            test_items["svc5_name"]: test_items["svc5_usr_perms"],  # empty direct permissions
        }
        for svc_name in services:
            svc = services[svc_name]  # type: JSON
            # still check format of non-test services, otherwise also check newly created expected permissions
            if svc_name in prior_services:
                skip_perm = True
                perms = utils.null
            else:
                skip_perm = False
                perms = expected_service_permissions[svc_name]
            utils.TestSetup.check_ServiceFormat(self, svc, has_children_resources=False, has_private_url=False,
                                                skip_permissions=skip_perm, override_permissions=perms)
            # no sub resource should be indicated, only that user has permission "somewhere in the hierarchy"
            utils.check_val_not_in("resources", svc)
            utils.check_val_not_in("children", svc)

    @runner.MAGPIE_TEST_USERS
    def test_GetUserServices_FilteredServiceTypes(self):
        """
        Validate user services returned as subset filtered by specified service-types.

        Only service-types where some permissions for an underlying service exist for the user are listed.
        Empty service-type sections are dropped, unless explicitly requested by ``type`` query parameter.

        .. seealso::
            :meth:`test_GetUserResources_FilteredServiceTypes`
        """
        utils.warn_version(self, "user service-type filter query", "3.16.0", skip=True)

        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestService(self, override_exist=True)  # service type API
        resp = utils.test_request(self, "GET", "/services", headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_true(bool(len(body["services"][self.test_service_type])), msg="Other services needed to test")

        svc_type1 = ServiceTHREDDS.service_type
        svc_type1_exist = body["services"][svc_type1]
        svc_type2 = ServiceNCWMS2.service_type
        svc_type2_exist = body["services"][svc_type2]

        new_test_svc = [
            ("test-get-user-service1", svc_type1, Permission.BROWSE),
            ("test-get-user-service2", svc_type1, Permission.BROWSE),
            ("test-get-user-service3", svc_type2, Permission.GET_CAPABILITIES),
        ]
        for svc_name, svc_type, svc_perm in new_test_svc:
            body = utils.TestSetup.create_TestService(
                self, override_service_name=svc_name, override_service_type=svc_type, override_exist=True
            )
            info = utils.TestSetup.get_ResourceInfo(self, body)
            svc_id = info["resource_id"]
            # set some permissions on services so they become available in listing
            utils.TestSetup.create_TestUserResourcePermission(
                self, override_resource_id=svc_id, override_permission=svc_perm
            )
        expect_svc1_names = {new_test_svc[0][0], new_test_svc[1][0]}
        expect_svc2_names = {new_test_svc[2][0]}

        # by default (no type filter), above service with permission should be returned
        # service types that the user has not any permission on (e.g.: API) should not be present
        path = "/users/{}/services".format(self.test_user_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_not_in(self.test_service_type, body["services"])
        utils.check_val_equal(len(body["services"][svc_type1]), 2)
        utils.check_val_equal(len(body["services"][svc_type2]), 1)

        # now test with filter, only requested type should be returned regardless if other had permissions
        path = "/users/{}/services?type={}".format(self.test_user_name, svc_type1)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(len(body["services"]), 1, msg="Only single service type requested should be returned")
        utils.check_val_is_in(svc_type1, body["services"])
        svc_type1_items = body["services"][svc_type1]
        utils.check_val_equal(set(svc_type1_items) - set(svc_type1_exist), expect_svc1_names)

        # verify comma-separated list of filter types
        path = "/users/{}/services?type={},{}".format(self.test_user_name, svc_type2, svc_type1)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(len(body["services"]), 2, msg="Only two service type requested should be returned")
        utils.check_val_is_in(svc_type1, body["services"])
        utils.check_val_is_in(svc_type2, body["services"])
        utils.check_val_equal(set(body["services"][svc_type1]) - set(svc_type1_exist), expect_svc1_names)
        utils.check_val_equal(set(body["services"][svc_type2]) - set(svc_type2_exist), expect_svc2_names)

        # verify that adding explicit type in filter creates the section even when there are no service to return
        # service type sections without permissions must be empty
        path = "/users/{}/services?type={},{}".format(self.test_user_name, svc_type1, self.test_service_type)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(len(body["services"]), 2, msg="Both service types requested should be returned")
        utils.check_val_is_in(svc_type1, body["services"])
        utils.check_val_equal(set(body["services"][svc_type1]) - set(svc_type1_exist), expect_svc1_names)
        utils.check_val_equal(body["services"][self.test_service_type], {})

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_SERVICES
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_GetUserServices_ServicePermissionsResolved(self):
        """
        Validate fix of incorrect resolved permissions on top-most resource (aka service) over multiple groups.

        Multiple permissions over groups where all returned instead of being combined as specified by ``resolve`` query.

        .. seealso::
            - :meth:`test_GetUserResources_ServicePermissionsResolved`
              (similar result, but provide more detailed nested resource tree with all corresponding permissions)
        """
        utils.warn_version(self, "user service resources permissions resolved fix", "3.16.0", skip=True)

        anonymous = get_constant("MAGPIE_ANONYMOUS_GROUP")
        grp1_info = utils.TestSetup.create_TestGroup(self, self.test_group_name + "-1", override_exist=True)
        grp2_info = utils.TestSetup.create_TestGroup(self, self.test_group_name + "-2", override_exist=True)
        grp1_name = grp1_info["group"]["group_name"]
        grp2_name = grp2_info["group"]["group_name"]
        user_info = utils.TestSetup.create_TestUser(self, override_group_name=anonymous, override_exist=True)
        user_name = user_info["user"]["user_name"]
        utils.TestSetup.assign_TestUserGroup(self, override_user_name=user_name, override_group_name=grp1_name)
        utils.TestSetup.assign_TestUserGroup(self, override_user_name=user_name, override_group_name=grp2_name)

        svc1_name = "test-service-1"
        svc1_info = utils.TestSetup.create_TestService(self, override_service_name=svc1_name, override_exist=True)
        svc1_id = utils.TestSetup.get_ResourceInfo(self, override_body=svc1_info)["resource_id"]
        svc2_name = "test-service-2"
        svc2_info = utils.TestSetup.create_TestService(self, override_service_name=svc2_name, override_exist=True)
        svc2_id = utils.TestSetup.get_ResourceInfo(self, override_body=svc2_info)["resource_id"]
        svc3_name = "test-service-3"
        svc3_info = utils.TestSetup.create_TestService(self, override_service_name=svc3_name, override_exist=True)
        svc3_id = utils.TestSetup.get_ResourceInfo(self, override_body=svc3_info)["resource_id"]

        # setup test permissions
        #                 | User  | Group1 | Group2 | Anonymous | Resolved (reason)
        # ----------------+-------+--------+--------+-----------+-------------------
        #   [svc1]        | r-A-R |        | r-A-R  | r-D-R     | r-A-R (user)
        #   [svc2]        |       |        | r-A-R  | r-D-R     | r-A-R (group2)
        #   [svc3]        |       | r-A-R  | r-D-R  |           | r-D-R (group2)
        perm = Permission.READ
        rAR = PermissionSet(perm, Access.ALLOW, Scope.RECURSIVE)  # noqa
        rDR = PermissionSet(perm, Access.DENY, Scope.RECURSIVE)   # noqa
        utils.TestSetup.create_TestUserResourcePermission(
            self, override_user_name=user_name, override_resource_id=svc1_id, override_permission=rAR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp2_name, override_resource_id=svc1_id, override_permission=rAR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=anonymous, override_resource_id=svc1_id, override_permission=rDR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp2_name, override_resource_id=svc2_id, override_permission=rAR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=anonymous, override_resource_id=svc2_id, override_permission=rDR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp1_name, override_resource_id=svc3_id, override_permission=rAR
        )
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp2_name, override_resource_id=svc3_id, override_permission=rDR
        )

        rAR_direct = PermissionSet(perm, Access.ALLOW, Scope.RECURSIVE, PermissionType.DIRECT)      # noqa
        rAR_inherit = PermissionSet(perm, Access.ALLOW, Scope.RECURSIVE, PermissionType.INHERITED)  # noqa
        rDR_inherit = PermissionSet(perm, Access.DENY, Scope.RECURSIVE, PermissionType.INHERITED)   # noqa

        # verify equal but also matching reasons to ensure resolution is not just by chance of duplicate permissions
        def check_equal_perms(perm_resp_json, perm_test, reason_info):
            # type: (JSON, PermissionSet, JSON) -> JSON
            utils.check_val_equal(len(perm_resp_json["permissions"]), 1)
            perm_resp_json = perm_resp_json["permissions"][0]
            reason_type = "user" if perm_test.type == PermissionType.DIRECT else "group"
            reason_name = reason_info[reason_type]["{}_name".format(reason_type)]
            reason_id = reason_info[reason_type]["{}_id".format(reason_type)]
            perm_test.reason = "{}:{}:{}".format(reason_type, reason_id, reason_name)
            utils.check_val_equal(perm_resp_json, perm_test.json())
            return perm_resp_json

        resolve_query = "resolve=true"
        svc1_perm_body = utils.TestSetup.check_GetUserResourcePermissions(self, user_name, svc1_id, query=resolve_query)
        svc1_perm_json = check_equal_perms(svc1_perm_body, rAR_direct, user_info)
        svc1_tree_body = utils.TestSetup.check_GetUserResources(self, user_name, query=resolve_query)
        svc1_tree_body = svc1_tree_body["resources"][self.test_service_type][svc1_name]  # noqa  # type: JSON
        svc1_tree_json = check_equal_perms(svc1_tree_body, rAR_direct, user_info)  # noqa
        utils.check_val_equal(svc1_perm_json, svc1_tree_json)

        svc2_perm_body = utils.TestSetup.check_GetUserResourcePermissions(self, user_name, svc2_id, query=resolve_query)
        svc2_perm_json = check_equal_perms(svc2_perm_body, rAR_inherit, grp2_info)
        svc2_tree_body = utils.TestSetup.check_GetUserResources(self, user_name, query=resolve_query)
        svc2_tree_body = svc2_tree_body["resources"][self.test_service_type][svc2_name]  # noqa  # type: JSON
        svc2_tree_json = check_equal_perms(svc2_tree_body, rAR_inherit, grp2_info)  # noqa
        utils.check_val_equal(svc2_perm_json, svc2_tree_json)

        svc3_perm_body = utils.TestSetup.check_GetUserResourcePermissions(self, user_name, svc3_id, query=resolve_query)
        svc3_perm_json = check_equal_perms(svc3_perm_body, rDR_inherit, grp2_info)
        svc3_tree_body = utils.TestSetup.check_GetUserResources(self, user_name, query=resolve_query)
        svc3_tree_body = svc3_tree_body["resources"][self.test_service_type][svc3_name]  # noqa  # type: JSON
        svc3_tree_json = check_equal_perms(svc3_tree_body, rDR_inherit, grp2_info)  # noqa
        utils.check_val_equal(svc3_perm_json, svc3_tree_json)

    @runner.MAGPIE_TEST_USERS
    def test_GetUserServiceResources_format(self):
        utils.TestSetup.create_TestService(self)
        utils.TestSetup.create_TestServiceResource(self)
        path = "/users/{usr}/services/{svc}/resources".format(usr=self.usr, svc=self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("service", body)
        svc_dict = body["service"]
        utils.TestSetup.check_ServiceFormat(self, svc_dict, has_private_url=False, override_permissions=[])

    @runner.MAGPIE_TEST_USERS
    def test_GetUserServiceResources_OnlyUserAndInheritedGroupPermissions(self):
        values = self.setup_UniquePermissionsForEach_UserGroupServiceResource()
        perm_svc_usr, perm_svc_grp, perm_res_usr, perm_res_grp, usr_name, _, svc_name, svc_type, res_id = values

        # without inherit flag, only user permissions are visible on service and resource
        path = "/users/{usr}/services/{svc}/resources".format(usr=usr_name, svc=svc_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["service"]["service_name"], svc_name)
        utils.check_val_equal(body["service"]["service_type"], svc_type)
        usr_svc_perms = utils.TestSetup.get_PermissionNames(self, perm_svc_usr)
        utils.check_all_equal(body["service"]["permission_names"], usr_svc_perms, any_order=True)
        utils.check_val_is_in(str(res_id), body["service"]["resources"])
        usr_svc_res_perms = body["service"]["resources"][str(res_id)]["permission_names"]  # noqa
        expect_perms = utils.TestSetup.get_PermissionNames(self, perm_res_usr)
        utils.check_all_equal(usr_svc_res_perms, expect_perms, any_order=True)

        # with inherit flag, both user and group permissions are visible on service and resource
        path = "/users/{usr}/services/{svc}/resources?inherit=true".format(usr=usr_name, svc=svc_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["service"]["service_name"], svc_name)
        utils.check_val_equal(body["service"]["service_type"], svc_type)
        usr_grp_svc_perms = utils.TestSetup.get_PermissionNames(self, [perm_svc_usr, perm_svc_grp])
        utils.check_all_equal(body["service"]["permission_names"], usr_grp_svc_perms, any_order=True)
        utils.check_val_is_in(str(res_id), body["service"]["resources"])
        res_perms = body["service"]["resources"][str(res_id)]["permission_names"]  # noqa
        usr_grp_res_perms = utils.TestSetup.get_PermissionNames(self, [perm_res_usr, perm_res_grp])
        utils.check_all_equal(res_perms, usr_grp_res_perms, any_order=True)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_PUBLIC
    def test_GetUserServiceResourcePermission_InheritedPublic_DirectPermission(self):
        """
        Tests that validates that non-admin user can obtain some specific resource permission via anonymous group
        permission applied by admin directly on that resource.
        """
        # setup
        utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"))
        utils.TestSetup.create_TestService(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body, full_detail=True)
        applicable_perms = info["permission_names"]
        applied_perm = applicable_perms[0]
        res_id = info["resource_id"]
        path = "/groups/{}/resources/{}/permissions".format(get_constant("MAGPIE_ANONYMOUS_GROUP"), res_id)
        data = {"permission_name": applied_perm}
        resp = utils.test_request(self, "POST", path, json=data, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 201, expected_method="POST")

        effective_perm_names = [applied_perm]
        if TestVersion(self.version) >= TestVersion("3.0"):
            effective_perm = PermissionSet(applied_perm, scope=Scope.MATCH)
            allowed_perm_names = utils.TestSetup.get_PermissionNames(self, effective_perm)
            denied_perm_names = {PermissionSet(perm).name for perm in applicable_perms} - {effective_perm.name}
            denied_perms = [PermissionSet(perm, access=Access.DENY, scope=Scope.MATCH) for perm in denied_perm_names]
            denied_perm_names = utils.TestSetup.get_PermissionNames(self, denied_perms)
            effective_perm_names = allowed_perm_names + denied_perm_names

        # test
        path = "/users/{}/resources/{}/permissions?effective=true".format(self.test_user_name, res_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("permission_names", body)
        utils.check_all_equal(effective_perm_names, body["permission_names"], any_order=True,
                              msg="Permission applied to anonymous group which user is member of should be effective")

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_PUBLIC
    def test_GetUserServiceResourcePermission_InheritedPublic_ParentPermission(self):
        """
        Tests that validates that non-admin user can obtain some specific resource permission via anonymous group
        permission applied on a parent resource of the targeted resource that supports sub-tree inheritance.
        """
        # setup
        anonymous = get_constant("MAGPIE_ANONYMOUS_GROUP")
        utils.TestSetup.create_TestUser(self, override_group_name=anonymous)
        info = utils.TestSetup.get_GroupInfo(self, override_group_name=anonymous)
        anonym_id = info["group_id"]
        utils.TestSetup.create_TestService(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        parent_id = info["resource_id"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=parent_id)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        applicable_perms = info["permission_names"]
        first_perm = applicable_perms[0]
        applied_perm = PermissionSet(first_perm, access=Access.ALLOW, scope=Scope.RECURSIVE).implicit_permission
        child_res_id = info["resource_id"]
        path = "/groups/{}/resources/{}/permissions".format(get_constant("MAGPIE_ANONYMOUS_GROUP"), parent_id)
        data = {"permission_name": applied_perm}
        resp = utils.test_request(self, "POST", path, json=data, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 201, expected_method="POST")

        # older API only returned existing permissions as allowed (missing ones being denied)
        # newer API always returns all applicable permissions during effective resolution, with Allow/Deny accordingly
        # furthermore, effective permissions are always 'MATCH' as they define access specifically for that item, with
        # all recursive parent resource inheritance pre-computed
        effective_perm = PermissionSet(applied_perm)
        if TestVersion(self.version) >= TestVersion("3.0"):
            effective_perm = PermissionSet(applied_perm, Access.ALLOW, Scope.MATCH, PermissionType.EFFECTIVE)

        # test
        path = "/users/{}/resources/{}/permissions?effective=true".format(self.test_user_name, child_res_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("permission_names", body)
        utils.check_val_is_in(effective_perm.implicit_permission, body["permission_names"],
                              msg="Permission applied to anonymous group which user is member of should be effective")
        if TestVersion(self.version) >= TestVersion("3.0"):
            perms_names = {PermissionSet(perm).name for perm in applicable_perms}
            perms_denied = [PermissionSet(perm, Access.DENY, Scope.MATCH, PermissionType.EFFECTIVE).json()
                            for perm in perms_names if perm != PermissionSet(applied_perm).name]
            effective_permissions = [effective_perm.json()] + perms_denied  # noqa
            if TestVersion(self.version) >= TestVersion("3.5.0"):
                effective_permissions[0]["reason"] = "group:{}:{}".format(anonym_id, anonymous)
                for perm in effective_permissions[1:]:
                    perm["reason"] = PERMISSION_REASON_DEFAULT
            utils.check_val_is_in("permissions", body)
            utils.check_all_equal(effective_permissions, body["permissions"], any_order=True)

    @runner.MAGPIE_TEST_USERS
    def test_PostUsers(self):
        body = utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"))
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_is_in("user_name", info)
        utils.check_val_type(info["user_name"], six.string_types)
        utils.check_val_is_in("email", info)
        utils.check_val_type(info["email"], six.string_types)
        utils.check_val_is_in("group_names", info)
        utils.check_val_type(info["group_names"], list)

        users = utils.TestSetup.get_RegisteredUsersList(self)
        utils.check_val_is_in(self.test_user_name, users)

    @runner.MAGPIE_TEST_USERS
    def test_PostUsers_InvalidParameters(self):
        utils.warn_version(self, "validate user creation inputs", "2.0.0", skip=True)
        utils.TestSetup.delete_TestUser(self)
        utils.TestSetup.create_TestGroup(self)

        # must add valid data for other fields than tested one,
        # otherwise validation could fail because of missing details for other fields evaluated before targeted one
        data = {
            "user_name": self.test_user_name,
            "email": "{}@mail.com".format(self.test_user_name),
            "password": self.test_user_name,
            "group_name": self.test_group_name,
        }
        for i, (code, variant) in enumerate([
            (400, {"user_name": ""}),
            (400, {"user_name": "   "}),
            (400, {"user_name": "abc???def"}),
            (400, {"user_name": "abc/def"}),
            (400, {"user_name": "A" * 1024}),  # too long
            (400, {"email": ""}),
            (400, {"email": "   "}),
            (400, {"email": "abc???def"}),
            (400, {"email": "abc/def"}),
            (400, {"email": "abc-def @ gmail dot com"}),
            (400, {"password": ""}),
            (400, {"password": "abc"}),  # not long enough
            (400, {"group_name": "!ABC!"}),
            (400, {"group_name": "abc/def"}),
            (400, {"group_name": ""}),
        ]):
            var_data = deepcopy(data)
            var_data.update(variant)
            resp = utils.test_request(self, "POST", "/users", json=var_data, expect_errors=True,
                                      headers=self.json_headers, cookies=self.cookies)
            test_iter = "(Test #{})".format(i)  # 0-based index to help identify error cause during debugging
            info = utils.check_response_basic_info(resp, code, expected_method="POST", extra_message=test_iter)
            utils.check_val_equal(info["param"]["name"], list(variant.keys())[0],  # sanity check of failure reason
                                  msg="failing input validation was not accomplished for expected field")

    @runner.MAGPIE_TEST_USERS
    def test_PostUsers_NoGroupParam_DefaultsAnonymous(self):
        """
        Validate that user created with non-special keyword group also becomes a member of ``MAGPIE_ANONYMOUS_GROUP`` to
        ensure he will have access to publicly available resources.
        """
        utils.warn_version(self, "user creation without group parameter", "2.0.0", skip=True)
        utils.TestSetup.delete_TestUser(self)

        data = {
            "user_name": self.test_user_name,
            "email": "{}@mail.com".format(self.test_user_name),
            "password": self.test_user_name
        }
        utils.TestSetup.create_TestUser(self, override_data=data)
        utils.TestSetup.check_UserGroupMembership(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"))

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    def test_PostUsers_ReservedKeyword_LoggedUser(self):
        data = {
            "user_name": get_constant("MAGPIE_LOGGED_USER"),
            "password": "pwd",  # noqa  # nosec
            "email": "email@mail.com",
            "group_name": self.test_group_name,
        }
        resp = utils.test_request(self, "POST", "/users", data=data,
                                  headers=self.json_headers, cookies=self.cookies, expect_errors=True)
        utils.check_response_basic_info(resp, 400, expected_method="POST")

        # the following specific contents are important as they are relied upon by the permissions 'magpie.register'
        # procedures that handle these special 'reserved keywords' cases to bypass user profile auto-creation errors
        json_body = utils.get_json_body(resp)
        utils.check_val_is_in("reserved keyword", json_body["detail"],
                              msg="Specific cause of bad request should be indicated in the error response.")

    @runner.MAGPIE_TEST_USERS
    def test_PostUsers_Conflict_Name(self):
        utils.TestSetup.create_TestGroup(self)
        body = utils.TestSetup.create_TestUser(self)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        data = {
            "user_name": self.test_user_name,
            "password": self.test_user_name,
            "email": info["email"].replace("email", "other-email"),
        }
        resp = utils.test_request(self, "POST", "/users", data=data,
                                  headers=self.json_headers, cookies=self.cookies, expect_errors=True)
        utils.check_response_basic_info(resp, 409, expected_method="POST")

    @runner.MAGPIE_TEST_USERS
    def test_PostUsers_Invalid_Name_Uppercase(self):
        """
        Do not allow creation of users that have uppercase characters.

        .. versionadded:: 3.37.2
        """
        utils.warn_version(self, "do not allow uppercase characters or spaces in user_names", "3.37.2", skip=True)
        data = {
            "user_name": self.test_user_name.upper(),
            "password": self.test_user_name,
            "email": "{}@mail.com".format(self.test_user_name),
        }
        resp = utils.test_request(self, "POST", "/users", data=data,
                                  headers=self.json_headers, cookies=self.cookies, expect_errors=True)
        utils.check_response_basic_info(resp, 400, expected_method="POST")

    @runner.MAGPIE_TEST_USERS
    def test_PostUsers_Invalid_Name_Whitespace(self):
        """
        Do not allow creation of users that have whitespace.

        .. versionadded:: 3.37.2
        """
        utils.warn_version(self, "do not allow uppercase characters or spaces in user_names", "3.37.2", skip=True)
        data = {
            "user_name": "a {}".format(self.test_user_name),
            "password": self.test_user_name,
            "email": "{}@mail.com".format(self.test_user_name),
        }
        resp = utils.test_request(self, "POST", "/users", data=data,
                                  headers=self.json_headers, cookies=self.cookies, expect_errors=True)
        utils.check_response_basic_info(resp, 400, expected_method="POST")

    @runner.MAGPIE_TEST_USERS
    def test_PostUsers_Conflict_Email(self):
        utils.warn_version(self, "user creation with duplicate email conflict", "3.11.0", skip=True)

        other_name = self.test_user_name + "-other"
        utils.TestSetup.delete_TestUser(self, override_user_name=other_name)
        utils.TestSetup.create_TestGroup(self)
        body = utils.TestSetup.create_TestUser(self)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        data = {
            "email": info["email"],
            "user_name": other_name,
            "password": self.test_user_name,
        }
        resp = utils.test_request(self, "POST", "/users", data=data,
                                  headers=self.json_headers, cookies=self.cookies, expect_errors=True)
        utils.check_response_basic_info(resp, 409, expected_method="POST")

    @runner.MAGPIE_TEST_USERS
    def test_PostUsers_Conflict_Email_CaseInsensitive(self):
        utils.warn_version(self, "user creation with duplicate case-insensitive email conflict", "3.27.0", skip=True)

        other_name = self.test_user_name + "-other"
        test_email = "random.guy@email.com"
        other_emails = [
            "Random.guy@email.com",
            "random.Guy@email.com",
            "random.guy@Email.com",
            "random.guy@email.COM",
            "RANDOM.GUY@EMAIL.COM",
        ]
        utils.TestSetup.delete_TestUser(self, override_user_name=other_name)
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self, override_email=test_email)
        data = {
            "user_name": other_name,
            "password": self.test_user_name,
        }
        for email in other_emails:
            data["email"] = email
            resp = utils.test_request(self, "POST", "/users", data=data,
                                      headers=self.json_headers, cookies=self.cookies, expect_errors=True)
            utils.check_response_basic_info(resp, 409, expected_method="POST")
        # sanity check that it was not due to duplicate user name, but indeed the email
        data["email"] = "some.new@email.com"
        resp = utils.test_request(self, "POST", "/users", data=data,
                                  headers=self.json_headers, cookies=self.cookies, expect_errors=True)
        utils.check_response_basic_info(resp, 201, expected_method="POST")

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    def test_UpdateUser_ReservedKeyword_LoggedUser(self):
        """
        Logged user requested by special keyword path variable could not update its own password.

        .. versionchanged:: 2.0

            Logged user is correctly resolved to the corresponding context user.
            Provided that user has sufficient access rights, the operation is now permitted.
        """
        utils.warn_version(self, "logged user cannot update its own information", "2.0.0", older=True, skip=True)
        utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"))
        path = "/users/{usr}".format(usr=get_constant("MAGPIE_LOGGED_USER"))
        new_user_name = self.test_user_name + "-new-put-over-logged-user"
        self.extra_user_names.add(new_user_name)
        data = {"user_name": new_user_name}
        resp = utils.test_request(self, self.update_method, path, data=data,
                                  headers=self.json_headers, cookies=self.cookies, expect_errors=True)
        utils.check_response_basic_info(resp, 400, expected_method=self.update_method)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUser_ReservedKeyword_AnonymousForbidden(self):
        utils.warn_version(self, "anonymous user cannot be updated", "3.22", skip=True)

        anon = get_constant("MAGPIE_ANONYMOUS_USER")
        path = "/users/{usr}".format(usr=anon)
        new_user_name = anon + "-updated"
        self.extra_user_names.add(new_user_name)
        data = {"user_name": new_user_name}
        resp = utils.test_request(self, self.update_method, path, data=data,
                                  headers=self.json_headers, cookies=self.cookies, expect_errors=True)
        utils.check_response_basic_info(resp, 403, expected_method=self.update_method)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUser_nothing(self):
        utils.TestSetup.create_TestUser(self, override_group_name=None)
        path = "/users/{usr}".format(usr=self.test_user_name)
        resp = utils.test_request(self, self.update_method, path, data={},
                                  headers=self.json_headers, cookies=self.cookies, expect_errors=True)
        utils.check_response_basic_info(resp, 400, expected_method=self.update_method)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUser_username(self):
        """
        Administrator level user is allowed to modify the username of another user.

        .. seealso::
            - :meth:`Interface_MagpieAPI_UsersAuth.test_UpdateUsers_username_Forbidden_AnyNonAdmin`
            - :meth:`Interface_MagpieAPI_UsersAuth.test_UpdateUsers_username_Forbidden_UpdateOthers`
        """
        utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"))
        new_name = self.test_user_name + "-new"
        self.extra_user_names.add(new_name)
        # cleanup in case the updated username already exists (ex: previous test execution failure)
        utils.TestSetup.delete_TestUser(self, override_user_name=new_name)

        # update existing user name
        data = {"user_name": new_name}
        path = "/users/{}".format(self.test_user_name)
        resp = utils.test_request(self, self.update_method, path, data=data,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method=self.update_method)

        # validate change of user name
        path = "/users/{}".format(new_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_equal(info["user_name"], new_name)

        # validate removed previous user name
        path = "/users/{}".format(self.test_user_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies,
                                  expect_errors=True)
        utils.check_response_basic_info(resp, 404, expected_method="GET")

        # validate effective new user name
        utils.check_or_try_logout_user(self)
        headers, cookies = utils.check_or_try_login_user(self, username=new_name, password=self.test_user_name,
                                                         use_ui_form_submit=True)
        resp = utils.test_request(self, "GET", "/session", headers=headers, cookies=cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["authenticated"], True)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_equal(info["user_name"], new_name)

        # validate ineffective previous user name
        utils.check_or_try_logout_user(self)
        headers, cookies = utils.check_or_try_login_user(
            self, username=self.test_user_name, password=self.test_user_name,
            use_ui_form_submit=True, expect_errors=True)
        utils.check_val_equal(cookies, {}, msg="CookiesType should be empty from login failure.")
        resp = utils.test_request(self, "GET", "/session", headers=headers, cookies=cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["authenticated"], False)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    def test_UpdateUser_username_ReservedKeyword_LoggedUser(self):
        """
        Even administrator level user is not allowed to update any user name to reserved keyword.
        """
        utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"))
        data = {"user_name": get_constant("MAGPIE_LOGGED_USER")}
        path = "/users/{usr}".format(usr=self.test_user_name)
        resp = utils.test_request(self, self.update_method, path, data=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 403, expected_method=self.update_method)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUser_username_Invalid_Uppercase(self):
        """
        Do not allow user_name that contains uppercase characters.

        .. versionadded:: 3.37.2
        """
        utils.warn_version(self, "do not allow uppercase characters or spaces in user_names", "3.37.2", skip=True)
        utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"))
        data = {"user_name": self.test_user_name.upper()}
        path = "/users/{usr}".format(usr=self.test_user_name)
        resp = utils.test_request(self, self.update_method, path, data=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 400, expected_method=self.update_method)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUser_username_Invalid_Whitespace(self):
        """
        Do not allow user_name that contains whitespace.

        .. versionadded:: 3.37.2
        """
        utils.warn_version(self, "do not allow uppercase characters or spaces in user_names", "3.37.2", skip=True)
        utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"))
        data = {"user_name": "a {}".format(self.test_user_name)}
        path = "/users/{usr}".format(usr=self.test_user_name)
        resp = utils.test_request(self, self.update_method, path, data=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 400, expected_method=self.update_method)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUser_email(self):
        utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"))
        new_email = "toto@new-email.lol"
        data = {"email": new_email}
        path = "/users/{usr}".format(usr=self.test_user_name)
        resp = utils.test_request(self, self.update_method, path, data=data,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method=self.update_method)

        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_equal(info["email"], new_email)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUser_password(self):
        utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"))
        old_password = self.test_user_name
        new_password = "n0t-SO-ez-2-Cr4cK"  # nosec
        data = {"password": new_password}
        path = "/users/{}".format(self.test_user_name)
        resp = utils.test_request(self, self.update_method, path, data=data,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method=self.update_method)
        utils.check_or_try_logout_user(self)

        # validate that the new password is effective
        headers, cookies = utils.check_or_try_login_user(
            self, username=self.test_user_name, password=new_password, use_ui_form_submit=True)
        resp = utils.test_request(self, "GET", "/session", headers=headers, cookies=cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["authenticated"], True)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_equal(info["user_name"], self.test_user_name)
        utils.check_or_try_logout_user(self)

        # validate that previous password is ineffective
        headers, cookies = utils.check_or_try_login_user(
            self, username=self.test_user_name, password=old_password,
            use_ui_form_submit=True, expect_errors=True)
        resp = utils.test_request(self, "GET", "/session", headers=headers, cookies=cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["authenticated"], False)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUser_PasswordTooShort(self):
        utils.warn_version(self, "user password min length validation", "2.0.0", skip=True)
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)

        data = {"password": pseudo_random_string(3)}
        path = "/users/{}".format(self.test_user_name)
        resp = utils.test_request(self, self.update_method, path, data=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 400, expected_method=self.update_method)

    @runner.MAGPIE_TEST_USERS
    def test_UpdateUser_status(self):
        """
        .. seealso::
             :meth:`Interface_MagpieAPI_UsersAuth.test_UpdateUsers_status_Forbidden_AnyNonAdmin`
        """
        utils.warn_version(self, "user status update", "3.9.0", skip=True)
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)

        path = "/users/{}".format(self.test_user_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["user"]["status"], self.get_user_status_value(UserStatuses.OK))

        data = {"status": UserStatuses.OK.value}  # name or number both supported
        resp = utils.test_request(self, self.update_method, path, json=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 400, expected_method=self.update_method,
                                        extra_message="Status update raised as bad request if no update required.")

        bad_value = {"status": -1}
        resp = utils.test_request(self, self.update_method, path, json=bad_value, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 400, expected_method=self.update_method,
                                        extra_message="Status update raised if value is not applicable.")

        webhook_update_error_status(self.test_user_name)  # simulate status invalid updated by webhook
        resp = utils.test_request(self, self.update_method, path, json=data,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method=self.update_method)

        # getting user information displays the updated status
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(body["user"]["status"], self.get_user_status_value(UserStatuses.OK))

    @runner.MAGPIE_TEST_USERS
    def test_GetUser_existing(self):
        utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"))

        path = "/users/{usr}".format(usr=self.test_user_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_is_in("user_name", info)
        utils.check_val_type(info["user_name"], six.string_types)
        utils.check_val_is_in("email", info)
        utils.check_val_type(info["email"], six.string_types)
        utils.check_val_is_in("group_names", info)
        utils.check_val_type(info["group_names"], list)

    @runner.MAGPIE_TEST_USERS
    def test_GetUser_missing(self):
        utils.TestSetup.check_NonExistingTestUser(self)
        path = "/users/{usr}".format(usr=self.test_user_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers,
                                  cookies=self.cookies, expect_errors=True)
        utils.check_response_basic_info(resp, 404, expected_method="GET")

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_DEFAULTS
    def test_ValidateDefaultGroups(self):
        resp = utils.test_request(self, "GET", "/groups", headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        groups = body["group_names"]
        utils.check_val_is_in(get_constant("MAGPIE_ANONYMOUS_GROUP"), groups)
        utils.check_val_is_in(get_constant("MAGPIE_USERS_GROUP"), groups)
        utils.check_val_is_in(get_constant("MAGPIE_ADMIN_GROUP"), groups)

    @runner.MAGPIE_TEST_GROUPS
    def test_PostUserGroup(self):
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        utils.TestSetup.assign_TestUserGroup(self)
        utils.TestSetup.check_UserGroupMembership(self)

    @runner.MAGPIE_TEST_GROUPS
    def test_PostUserGroup_not_found(self):
        path = "/users/{usr}/groups".format(usr=get_constant("MAGPIE_ADMIN_USER"))
        data = {"group_name": "not_found"}
        resp = utils.test_request(self, "POST", path, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies, data=data)
        utils.check_response_basic_info(resp, 404, expected_method="POST")

    @runner.MAGPIE_TEST_GROUPS
    def test_PostUserGroup_conflict(self):
        path = "/users/{usr}/groups".format(usr=get_constant("MAGPIE_ADMIN_USER"))
        data = {"group_name": get_constant("MAGPIE_ADMIN_GROUP")}
        resp = utils.test_request(self, "POST", path, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies, data=data)
        utils.check_response_basic_info(resp, 409, expected_method="POST")

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_GROUPS
    def test_PostUserGroup_ReservedKeyword_AnonymousForbidden(self):
        utils.warn_version(self, "anonymous user assign any other group restricted", "3.22", skip=True)

        utils.TestSetup.create_TestGroup(self)
        anon = get_constant("MAGPIE_ANONYMOUS_USER")
        path = "/users/{}/groups".format(anon)
        data = {"group_name": self.test_group_name}
        resp = utils.test_request(self, "POST", path, data=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, expected_method="POST", expected_code=403)
        utils.check_val_is_in("anonymous", body["detail"].lower())

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_LOGGED
    def test_PostUserGroup_AllowAdmin_SelfAssignMembership(self):
        """
        Admin-level user is allowed to assign itself to any group.

        .. seealso::
            - :meth:`Interface_MagpieAPI_UsersAuth.test_PostUserGroup_Forbidden_SelfAssignMembership`
        """
        # logged admin user assigns itself to new test group
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.assign_TestUserGroup(self, override_user_name=self.usr)

        # new user assigned to admin-group by current admin-user, then that new-user self-assigns to test group
        utils.TestSetup.create_TestUser(self)
        utils.TestSetup.assign_TestUserGroup(self, override_group_name=self.grp)
        utils.check_or_try_logout_user(self)
        utils.check_or_try_login_user(self, username=self.test_user_name, password=self.test_user_name)
        utils.TestSetup.assign_TestUserGroup(self, override_user_name=self.test_user_name,
                                             override_headers=self.json_headers, override_cookies=self.cookies)

    @runner.MAGPIE_TEST_USERS
    def test_DeleteUser_DeleteSelf(self):
        """
        A generic admin user is allowed to delete his own account.
        """
        # Create a test admin user
        utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ADMIN_GROUP"))

        # login as test admin user and delete its own account
        utils.check_or_try_logout_user(self)
        self.test_headers, self.test_cookies = utils.check_or_try_login_user(
            self, username=self.test_user_name, password=self.test_user_name, use_ui_form_submit=True)

        path = "/users/{usr}".format(usr=self.test_user_name)
        resp = utils.test_request(self, "DELETE", path, headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 200, expected_method="GET")

        # verify if user cannot log back in
        resp = utils.test_request(self, "POST", "/signin", headers=self.json_headers, cookies={}, expect_errors=True,
                                  data={"user_name": self.test_user_name, "password": self.test_user_name})
        utils.check_response_basic_info(resp, 401, expected_method="POST")

        # login as admin and validate if the test admin user doesn't exist
        self.login_admin()
        utils.TestSetup.check_NonExistingTestUser(self)

    @runner.MAGPIE_TEST_USERS
    def test_DeleteUser_DeleteOthers(self):
        """
        Admin user is allowed to delete other users.
        """
        utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"))
        path = "/users/{usr}".format(usr=self.test_user_name)
        resp = utils.test_request(self, "DELETE", path, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.TestSetup.check_NonExistingTestUser(self)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_DEFAULTS
    def test_DeleteUser_SelfDelete_Forbidden_ReservedKeyword_Admin(self):
        """
        The special admin user cannot be self deleted.
        """
        admin = get_constant("MAGPIE_ADMIN_USER")
        users = utils.TestSetup.get_RegisteredUsersList(self)
        utils.check_val_is_in(admin, users, msg="Admin user pre-requirement missing for test.")

        # Check if the special admin user cannot delete itself
        path = "/users/{}".format(admin)
        resp = utils.test_request(self, "DELETE", path, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 403, expected_method="DELETE")
        users = utils.TestSetup.get_RegisteredUsersList(self)
        utils.check_val_is_in(admin, users, msg="Admin special user should still exist.")

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_DEFAULTS
    def test_DeleteUser_DeleteOthers_Forbidden_ReservedKeyword_Admin(self):
        """
        The special admin user cannot be deleted by another admin.
        """
        admin = get_constant("MAGPIE_ADMIN_USER")
        users = utils.TestSetup.get_RegisteredUsersList(self)
        utils.check_val_is_in(admin, users, msg="Admin user pre-requirement missing for test.")

        # Create a test admin user
        utils.TestSetup.create_TestUser(self, override_group_name=get_constant("MAGPIE_ADMIN_GROUP"))

        # login as test admin user
        utils.check_or_try_logout_user(self)
        self.test_headers, self.test_cookies = utils.check_or_try_login_user(
            self, username=self.test_user_name, password=self.test_user_name, use_ui_form_submit=True)

        # Attempt to delete the special admin
        path = "/users/{}".format(admin)
        resp = utils.test_request(self, "DELETE", path, expect_errors=True,
                                  headers=self.test_headers, cookies=self.test_cookies)
        utils.check_response_basic_info(resp, 403, expected_method="DELETE")

        # Delete the temporary admin user and sign back in to special admin user
        path = "/users/{usr}".format(usr=self.test_user_name)
        utils.test_request(self, "DELETE", path, headers=self.test_headers, cookies=self.test_cookies)
        resp = utils.test_request(self, "POST", "/signin", headers=self.json_headers, cookies={},
                                  data={"user_name": self.usr, "password": self.pwd})
        utils.check_response_basic_info(resp, 200, expected_method="POST")

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_DEFAULTS
    def test_DeleteUser_Forbidden_ReservedKeyword_Anonymous(self):
        """
        Even administrator level user is not allowed to remove the special anonymous user.
        """
        anonymous = get_constant("MAGPIE_ANONYMOUS_USER")
        users = utils.TestSetup.get_RegisteredUsersList(self)
        utils.check_val_is_in(anonymous, users, msg="Anonymous user pre-requirement missing for test.")
        path = "/users/{}".format(anonymous)
        resp = utils.test_request(self, "DELETE", path, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 403, expected_method="DELETE")
        users = utils.TestSetup.get_RegisteredUsersList(self)
        utils.check_val_is_in(anonymous, users, msg="Anonymous special user should still exist.")

    @runner.MAGPIE_TEST_USERS
    def test_DeleteUser_not_found(self):
        path = "/users/magpie-unittest-random-user"
        resp = utils.test_request(self, "DELETE", path, headers=self.json_headers, cookies=self.cookies,
                                  expect_errors=True)
        utils.check_response_basic_info(resp, 404, expected_method="DELETE")

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_GROUPS
    def test_DeleteUserGroup(self):
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        utils.TestSetup.assign_TestUserGroup(self)
        path = "/users/{usr}/groups/{grp}".format(usr=self.test_user_name, grp=self.test_group_name)
        resp = utils.test_request(self, "DELETE", path, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method="DELETE")
        path = "/users/{usr}/groups".format(usr=self.test_user_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_not_in(self.test_group_name, body["group_names"])
        path = "/groups/{grp}".format(grp=self.test_group_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_not_in(self.test_user_name, body["group"]["user_names"])
        utils.check_val_equal(body["group"]["member_count"], 0)
        utils.warn_version(self, "Member count invalid (always zero).", "0.10.0", skip=False)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_GROUPS
    def test_DeleteUserGroup_ReservedKeyword_AnonymousForbidden(self):
        """
        Special anonymous user is not allowed to be removed from anonymous group.

        This should be validated in more generic condition that nobody can quit public group, but make sure explicitly.

        .. seealso::
            :func:`test_DeleteUserGroup_LeavePublic_AnonymousForbidden`
        """
        utils.warn_version(self, "anonymous user assign any other group restricted", "3.22", skip=True)

        anon_usr = get_constant("MAGPIE_ANONYMOUS_USER")
        anon_grp = get_constant("MAGPIE_ANONYMOUS_GROUP")
        path = "/users/{}/groups/{}".format(anon_usr, anon_grp)
        resp = utils.test_request(self, "DELETE", path, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, expected_method="DELETE", expected_code=403)
        utils.check_val_is_in("anonymous", body["detail"].lower())

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_GROUPS
    def test_DeleteUserGroup_LeavePublic_AnonymousForbidden(self):
        """
        Nobody is allowed to remove anonymous group membership to ensure 'Public' resource permission remain coherent.
        """
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)

        path = "/users/{}/groups/{}".format(self.test_user_name, get_constant("MAGPIE_ANONYMOUS_GROUP"))
        resp = utils.test_request(self, "DELETE", path, json={}, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, expected_method="DELETE", expected_code=403)

        # validate unmodified membership with admin user
        utils.check_or_try_logout_user(self)
        utils.check_or_try_login_user(self, username=self.usr, password=self.pwd)
        utils.TestSetup.check_UserGroupMembership(self, override_group_name=get_constant("MAGPIE_ANONYMOUS_GROUP"))

    @runner.MAGPIE_TEST_GROUPS
    def test_GetGroups(self):
        utils.TestSetup.create_TestGroup(self)
        path = "/groups"
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("group_names", body)
        for group in [
            get_constant("MAGPIE_ADMIN_GROUP"),
            get_constant("MAGPIE_USERS_GROUP"),
            get_constant("MAGPIE_ANONYMOUS_GROUP"),
            self.test_group_name,
        ]:
            utils.check_val_is_in(group, body["group_names"])

    @runner.MAGPIE_TEST_GROUPS
    def test_GetGroup_admin(self):
        admin_grp = get_constant("MAGPIE_ADMIN_GROUP")
        admin_usr = get_constant("MAGPIE_ADMIN_USER")
        path = "/groups/{grp}".format(grp=admin_grp)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("group", body)
        utils.check_val_is_in(admin_usr, body["group"]["user_names"],
                              msg="Admin user should be automatically assigned to administrator group.")
        if TestVersion(self.version) > TestVersion("3.6"):
            utils.check_val_type(body["group"]["priority"], str)
            utils.check_val_equal(body["group"]["priority"], "max")

    @runner.MAGPIE_TEST_GROUPS
    def test_GetGroup_exists(self):
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        utils.TestSetup.assign_TestUserGroup(self)

        path = "/groups/{grp}".format(grp=self.test_group_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("group", body)
        utils.check_val_type(body["group"], dict)
        utils.check_val_is_in("user_names", body["group"])
        utils.check_val_type(body["group"]["user_names"], list)
        utils.check_val_is_in(self.test_user_name, body["group"]["user_names"])
        utils.check_val_is_in("group_id", body["group"])
        utils.check_val_type(body["group"]["group_id"], int)
        utils.check_val_is_in("description", body["group"])
        utils.check_val_type(body["group"]["description"], utils.OPTIONAL_STRING_TYPES)
        utils.check_val_is_in("group_name", body["group"])
        utils.check_val_type(body["group"]["group_name"], six.string_types)
        utils.check_val_is_in("member_count", body["group"])
        utils.check_val_type(body["group"]["member_count"], int)
        if TestVersion(self.version) >= TestVersion("0.10.0"):
            utils.check_val_equal(body["group"]["member_count"], 1)
        else:
            utils.warn_version(self, "Member count invalid (always zero).", "0.10.0", skip=False)

    @runner.MAGPIE_TEST_GROUPS
    def test_GetGroup_count(self):
        utils.warn_version(self, "Member count invalid (always zero).", "0.10.0", skip=True)

        utils.TestSetup.create_TestGroup(self)
        path = "/groups/{grp}".format(grp=self.test_group_name)
        for i in range(3):
            resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
            body = utils.check_response_basic_info(resp, 200, expected_method="GET")
            utils.check_val_equal(body["group"]["member_count"], i)
            user_name = "magpie-unittest-user-group-{}".format(i)
            self.extra_user_names.add(user_name)
            utils.TestSetup.delete_TestUser(self, override_user_name=user_name)  # clean other test runs
            utils.TestSetup.create_TestUser(self, override_user_name=user_name)
            utils.TestSetup.assign_TestUserGroup(self, override_user_name=user_name)
            resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
            body = utils.check_response_basic_info(resp, 200, expected_method="GET")
            utils.check_val_equal(body["group"]["member_count"], i + 1)

    @runner.MAGPIE_TEST_GROUPS
    def test_GetGroup_not_found(self):
        path = "/groups/magpie-unittest-random-group"
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies,
                                  expect_errors=True)
        utils.check_response_basic_info(resp, 404, expected_method="GET")

    @runner.MAGPIE_TEST_GROUPS
    def test_PostGroups(self):
        utils.TestSetup.delete_TestGroup(self)  # setup as required
        utils.TestSetup.create_TestGroup(self)  # actual test
        utils.TestSetup.delete_TestGroup(self)  # cleanup

    @runner.MAGPIE_TEST_GROUPS
    def test_PostGroups_ReturnedID(self):
        utils.warn_version(self, "group ID returned immediately in creation response", "3.5.0", skip=True)

        utils.TestSetup.delete_TestGroup(self)
        # do the call manually to ensure there are no extra steps introduced by test utils
        data = {"group_name": self.test_group_name}
        resp = utils.test_request(self, "POST", "/groups", json=data, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 201, expected_method="POST")
        utils.check_val_is_in("group", body)
        utils.check_val_is_in("group_id", body["group"])
        utils.check_val_type(body["group"]["group_id"], int, msg="Group ID should be returned with valid int, not None")

    @runner.MAGPIE_TEST_GROUPS
    def test_PostGroups_conflict(self):
        utils.TestSetup.delete_TestGroup(self)
        utils.TestSetup.create_TestGroup(self)
        data = {"group_name": self.test_group_name}
        resp = utils.test_request(self, "POST", "/groups", json=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 409, expected_method="POST")

    @runner.MAGPIE_TEST_GROUPS
    def test_UpdateGroup_Name(self):
        new_group_name = "{}-new-name".format(self.test_group_name)
        self.extra_group_names.add(new_group_name)
        utils.TestSetup.delete_TestGroup(self, override_group_name=new_group_name)
        utils.TestSetup.create_TestGroup(self)

        path = "/groups/{}".format(self.test_group_name)
        data = {"group_name": new_group_name}
        resp = utils.test_request(self, self.update_method, path, json=data,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method=self.update_method)
        resp = utils.test_request(self, "GET", path, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 404)

        path = "/groups/{}".format(new_group_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_equal(body["group"]["group_name"], new_group_name)
        path = "/groups/{}".format(new_group_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200)

    @runner.MAGPIE_TEST_GROUPS
    def test_UpdateGroup_Discoverable(self):
        utils.TestSetup.create_TestGroup(self, override_discoverable=False)

        path = "/groups/{}".format(self.test_group_name)
        data = {"discoverable": True}
        resp = utils.test_request(self, self.update_method, path, json=data,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method=self.update_method)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_equal(body["group"]["discoverable"], True)

    @runner.MAGPIE_TEST_GROUPS
    def test_UpdateGroup_Terms_BadRequest(self):
        terms = "Test terms and conditions."
        utils.TestSetup.create_TestGroup(self, override_terms=terms)

        path = "/groups/{}".format(self.test_group_name)
        data = {"terms": "Bad request, trying to change the terms & conditions."}
        resp = utils.test_request(self, self.update_method, path, json=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        # T&C should be immutable
        utils.check_response_basic_info(resp, 400, expected_method=self.update_method)

        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_equal(body["group"]["terms"], terms)

    @runner.MAGPIE_TEST_GROUPS
    def test_UpdateGroup_MultipleFields(self):
        data = {"group_name": self.test_group_name, "discoverable": True, "description": "test-group"}
        new_group_name = "{}-new-name".format(self.test_group_name)
        self.extra_group_names.add(new_group_name)
        utils.TestSetup.delete_TestGroup(self, override_group_name=new_group_name)
        utils.TestSetup.create_TestGroup(self, override_data=data)

        path = "/groups/{}".format(self.test_group_name)
        desc = "new-test-group"
        data = {"group_name": new_group_name, "discoverable": False, "description": desc}
        resp = utils.test_request(self, self.update_method, path, json=data,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method=self.update_method)
        path = "/groups/{}".format(new_group_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_equal(body["group"]["group_name"], new_group_name)
        utils.check_val_equal(body["group"]["discoverable"], False)
        utils.check_val_equal(body["group"]["description"], desc)

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_DEFAULTS
    def test_DeleteGroup_forbidden_ReservedKeyword_Anonymous(self):
        """
        Even administrator level user is not allowed to remove the special keyword anonymous group.
        """
        anonymous = get_constant("MAGPIE_ANONYMOUS_GROUP")
        groups = utils.TestSetup.get_RegisteredGroupsList(self)
        utils.check_val_is_in(anonymous, groups, msg="Anonymous group pre-requirement missing for test.")
        path = "/groups/{}".format(anonymous)
        resp = utils.test_request(self, "DELETE", path, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 403, expected_method="DELETE")
        groups = utils.TestSetup.get_RegisteredGroupsList(self)
        utils.check_val_is_in(anonymous, groups, msg="Anonymous special group should still exist.")

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_DEFAULTS
    def test_DeleteGroup_forbidden_ReservedKeyword_Admin(self):
        """
        Even administrator level user is not allowed to remove the special keyword admin group.
        """
        admins = get_constant("MAGPIE_ADMIN_GROUP")
        groups = utils.TestSetup.get_RegisteredGroupsList(self)
        utils.check_val_is_in(admins, groups, msg="Admin group pre-requirement missing for test.")
        path = "/groups/{}".format(admins)
        resp = utils.test_request(self, "DELETE", path, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 403, expected_method="DELETE")
        groups = utils.TestSetup.get_RegisteredGroupsList(self)
        utils.check_val_is_in(admins, groups, msg="Admin special group should still exist.")

    @runner.MAGPIE_TEST_GROUPS
    def test_GetGroupUsers_not_found(self):
        fake_group = "magpie-unittest-random-group"
        utils.TestSetup.delete_TestGroup(self, override_group_name=fake_group)
        path = "/groups/{}/users".format(fake_group)
        resp = utils.test_request(self, "GET", path, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 404, expected_method="GET")

    @runner.MAGPIE_TEST_GROUPS
    def test_GetGroupServices(self):
        path = "/groups/{grp}/services".format(grp=self.grp)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("services", body)
        services = body["services"]
        utils.check_val_type(services, dict)
        service_types = utils.get_service_types_for_version(self.version)
        # as of version 0.7.0, visible services depend on the connected user permissions,
        # so all services types not necessarily returned in the response
        if TestVersion(self.version) < TestVersion("0.7.0"):
            utils.check_all_equal(list(services), service_types, any_order=True)
        for svc_type in services:
            utils.check_val_is_in(svc_type, service_types)  # one of valid service types
            for svc in services[svc_type]:
                svc_dict = services[svc_type][svc]  # type: JSON
                utils.check_val_type(svc_dict, dict)
                utils.check_val_is_in("resource_id", svc_dict)
                utils.check_val_is_in("service_name", svc_dict)
                utils.check_val_is_in("service_type", svc_dict)
                utils.check_val_is_in("public_url", svc_dict)
                utils.check_val_is_in("permission_names", svc_dict)
                utils.check_val_type(svc_dict["resource_id"], int)
                utils.check_val_type(svc_dict["service_name"], six.string_types)
                utils.check_val_type(svc_dict["service_type"], six.string_types)
                utils.check_val_type(svc_dict["public_url"], six.string_types)
                utils.check_val_type(svc_dict["permission_names"], list)
                if TestVersion(self.version) >= TestVersion("0.7.0"):
                    utils.check_val_is_in("service_sync_type", svc_dict)
                    utils.check_val_type(svc_dict["service_sync_type"], utils.OPTIONAL_STRING_TYPES)
                    utils.check_val_not_in("service_url", svc_dict)
                else:
                    utils.check_val_is_in("service_url", svc_dict)
                    utils.check_val_type(svc_dict["service_url"], six.string_types)

    @runner.MAGPIE_TEST_GROUPS
    def test_GetGroupServiceResources(self):
        utils.TestSetup.create_TestService(self)
        utils.TestSetup.create_TestServiceResource(self)
        path = "/groups/{grp}/services/{svc}/resources".format(grp=self.grp, svc=self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("service", body)
        svc_dict = body["service"]
        utils.TestSetup.check_ServiceFormat(self, svc_dict, has_private_url=False, override_permissions=[])

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_GetGroupServicePermissions(self):
        utils.TestSetup.create_TestGroup(self)
        body = utils.TestSetup.create_TestService(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=info["resource_id"])

        path = "/groups/{}/services/{}/permissions".format(self.test_group_name, self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        perm_names = utils.TestSetup.get_PermissionNames(self, self.test_service_perm)
        perm = PermissionSet(perm_names[-1], typ=PermissionType.APPLIED)
        utils.check_all_equal(body["permission_names"], perm_names, any_order=True)
        utils.check_val_equal(body["permissions"], [perm.json()])

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_UpdateGroupServicePermissions(self):
        utils.warn_version(self, "update group permissions", "3.0", skip=True)

        # setup initial permission on service
        utils.TestSetup.create_TestGroup(self)
        body = utils.TestSetup.create_TestService(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=info["resource_id"])

        path = "/groups/{}/services/{}/permissions".format(self.test_group_name, self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_equal(len(body["permissions"]), 1)
        perm = body["permissions"][0]  # type: PermissionDict
        utils.check_val_equal(perm["access"], Access.ALLOW.value)
        utils.check_val_equal(perm["scope"], Scope.RECURSIVE.value)

        # update existing permission
        perm = {"name": perm["name"], "access": Access.DENY.value, "scope": Scope.MATCH.value}
        data = {"permission": perm}
        resp = utils.test_request(self, "PUT", path, json=data, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method="PUT")
        perm.update({"type": PermissionType.APPLIED.value})
        expect_perms = [perm]

        # create new permission
        perm = {"name": Permission.WRITE.value}
        data = {"permission": perm}  # only name, others should use defaults
        resp = utils.test_request(self, "PUT", path, json=data, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 201, expected_method="PUT")
        perm.update({"access": Access.ALLOW.value,
                     "scope": Scope.RECURSIVE.value,
                     "type": PermissionType.APPLIED.value})
        expect_perms.append(perm)

        # validate both permissions exist
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        perms = body["permissions"]
        utils.check_val_equal(len(perms), 2, msg="New permission of different name should leave other intact.")
        utils.check_all_equal(perms, expect_perms, any_order=True)

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_DeleteGroupServicePermissions(self):
        utils.warn_version(self, "delete group permissions with body", "3.0", skip=True)

        utils.TestSetup.create_TestGroup(self)
        body = utils.TestSetup.create_TestService(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res_id = info["resource_id"]
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=res_id)

        # create 2 permissions to validate DELETE is only applied on targeted 'similar' permission by name
        other_perm = Permission.WRITE.value
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=res_id,
                                                           override_permission=other_perm)

        path = "/groups/{}/services/{}/permissions".format(self.test_group_name, self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_equal(len(body["permissions"]), 2)
        perm = body["permissions"][0]
        data = {"permission": perm}  # submit with JSON object
        resp = utils.test_request(self, "DELETE", path, json=data, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method="DELETE")

        # validate with GET because DELETE body does not have permission
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(len(body["permissions"]), 1)
        perm = body["permissions"][0]  # type: JSON
        utils.check_val_equal(perm["name"], other_perm)

        data = {"permission": other_perm}  # submit with name, should still find similar permission
        resp = utils.test_request(self, "DELETE", path, json=data, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method="DELETE")

        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(len(body["permission_names"]), 0)
        utils.check_val_equal(len(body["permissions"]), 0)

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_DeleteGroupServicePermissionName(self):
        utils.TestSetup.create_TestGroup(self)
        body = utils.TestSetup.create_TestService(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        body = utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=info["resource_id"])
        perm = body["permission_name"]

        path = "/groups/{}/services/{}/permissions/{}".format(self.test_group_name, self.test_service_name, perm)
        resp = utils.test_request(self, "DELETE", path, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method="DELETE")

        # validate with GET because DELETE body does not have permission
        path = "/groups/{}/services/{}/permissions".format(self.test_group_name, self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(len(body["permission_names"]), 0)
        utils.check_val_equal(len(body["permissions"]), 0)

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_GetGroupResourcePermissions(self):
        utils.TestSetup.create_TestGroup(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res_id = info["resource_id"]
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=res_id)

        path = "/groups/{}/resources/{}/permissions".format(self.test_group_name, res_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        perm_names = utils.TestSetup.get_PermissionNames(self, self.test_resource_perm_name)
        perm = PermissionSet(perm_names[-1], typ=PermissionType.APPLIED)
        utils.check_all_equal(body["permission_names"], perm_names, any_order=True)
        utils.check_val_equal(body["permissions"], [perm.json()])

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_UpdateGroupResourcePermissions(self):
        utils.warn_version(self, "update group permissions", "3.0", skip=True)

        # setup initial permission on service
        utils.TestSetup.create_TestGroup(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=info["resource_id"])

        path = "/groups/{}/resources/{}/permissions".format(self.test_group_name, info["resource_id"])
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_equal(len(body["permissions"]), 1)
        perm = body["permissions"][0]  # type: PermissionDict
        utils.check_val_equal(perm["access"], Access.ALLOW.value)
        utils.check_val_equal(perm["scope"], Scope.RECURSIVE.value)

        # update existing permission
        perm = {"name": perm["name"], "access": Access.DENY.value, "scope": Scope.MATCH.value}
        data = {"permission": perm}
        resp = utils.test_request(self, "PUT", path, json=data, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method="PUT")
        perm.update({"type": PermissionType.APPLIED.value})
        expect_perms = [perm]

        # create new permission
        perm = {"name": Permission.WRITE.value}
        data = {"permission": perm}  # only name, others should use defaults
        resp = utils.test_request(self, "PUT", path, json=data, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 201, expected_method="PUT")
        perm.update({"access": Access.ALLOW.value,
                     "scope": Scope.RECURSIVE.value,
                     "type": PermissionType.APPLIED.value})
        expect_perms.append(perm)

        # validate both permissions exist
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        perms = body["permissions"]
        utils.check_val_equal(len(perms), 2, msg="New permission of different name should leave other intact.")
        utils.check_all_equal(perms, expect_perms, any_order=True)

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_DeleteGroupResourcePermissions(self):
        utils.warn_version(self, "delete group permissions with body", "3.0", skip=True)

        utils.TestSetup.create_TestGroup(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=info["resource_id"])

        path = "/groups/{}/resources/{}/permissions".format(self.test_group_name, info["resource_id"])
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_equal(len(body["permissions"]), 1)
        perm = body["permissions"][0]
        data = {"permission": perm}
        resp = utils.test_request(self, "DELETE", path, json=data, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method="DELETE")

        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200)
        utils.check_val_equal(len(body["permission_names"]), 0)
        utils.check_val_equal(len(body["permissions"]), 0)

    @runner.MAGPIE_TEST_GROUPS
    @runner.MAGPIE_TEST_PERMISSIONS
    def test_DeleteGroupResourcePermissionName(self):
        utils.TestSetup.create_TestGroup(self)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        body = utils.TestSetup.create_TestGroupResourcePermission(self, override_resource_id=info["resource_id"])
        perm = body["permission_name"]

        path = "/groups/{}/resources/{}/permissions/{}".format(self.test_group_name, info["resource_id"], perm)
        resp = utils.test_request(self, "DELETE", path, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method="DELETE")

        # validate with GET since no name returned in DELETE response
        path = "/groups/{}/resources/{}/permissions".format(self.test_group_name, info["resource_id"])
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_equal(len(body["permission_names"]), 0)
        utils.check_val_equal(len(body["permissions"]), 0)

    @runner.MAGPIE_TEST_SERVICES
    def test_GetServices_ResponseFormat_Default(self):
        utils.TestSetup.create_TestService(self)
        resp = utils.test_request(self, "GET", "/services", headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("services", body)
        utils.check_val_type(body["services"], dict)
        service_types = utils.get_service_types_for_version(self.version)
        utils.check_all_equal(list(body["services"]), service_types, any_order=True)
        for svc_type in body["services"]:
            for svc_name in body["services"][svc_type]:
                svc_info = body["services"][svc_type][svc_name]  # type: JSON
                utils.TestSetup.check_ServiceFormat(self, svc_info, has_children_resources=False)

    @runner.MAGPIE_TEST_SERVICES
    def test_GetServices_ResponseFormat_Flatten(self):
        utils.warn_version(self, "Service flattened listing as objects with query parameter", "2.0.0", skip=True)

        resp = utils.test_request(self, "GET", "/services", headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        svc_name_list = []
        for svc_type in body["services"]:
            for svc_name in body["services"][svc_type]:
                svc_name_list.append(svc_name)

        path = "/services?flatten=true"
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("services", body)
        utils.check_val_type(body["services"], list)
        utils.check_val_equal(len(body["services"]), len(svc_name_list))
        for svc_info in body["services"]:  # type: JSON
            utils.TestSetup.check_ServiceFormat(self, svc_info, has_private_url=True, has_children_resources=False)
        service_names = [svc["service_name"] for svc in body["services"]]  # noqa
        utils.check_all_equal(service_names, svc_name_list, any_order=True)

    @runner.MAGPIE_TEST_SERVICES
    def test_PostServices_ResponseFormat(self):
        body = utils.TestSetup.create_TestService(self)
        utils.check_val_is_in("service", body)
        utils.TestSetup.check_ServiceFormat(self, body["service"], has_private_url=True, has_children_resources=False)

    @runner.MAGPIE_TEST_SERVICES
    def test_PatchService_UpdateSuccess(self):
        body = utils.TestSetup.create_TestService(self)
        service = body["service"]
        new_svc_name = str(service["service_name"]) + "-updated"
        new_svc_url = str(service["service_url"]) + "/updated"
        self.extra_service_names.add(new_svc_name)
        utils.TestSetup.delete_TestService(self, override_service_name=new_svc_name)
        path = "/services/{svc}".format(svc=service["service_name"])
        data = {"service_name": new_svc_name, "service_url": new_svc_url}
        resp = utils.test_request(self, self.update_method, path, json=data,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, expected_method=self.update_method)
        utils.check_val_is_in("service", body)
        utils.TestSetup.check_ServiceFormat(self, body["service"], has_private_url=True, has_children_resources=False)
        utils.check_val_equal(body["service"]["service_url"], new_svc_url)
        utils.check_val_equal(body["service"]["service_name"], new_svc_name)

    @runner.MAGPIE_TEST_SERVICES
    def test_PatchService_UpdateConflict(self):
        body = utils.TestSetup.create_TestService(self)
        service = body["service"]
        new_svc_name = str(service["service_name"]) + "-updated"
        new_svc_url = str(service["service_url"]) + "/updated"
        self.extra_service_names.add(new_svc_name)
        try:
            utils.TestSetup.create_TestService(self, override_service_name=new_svc_name)
            path = "/services/{svc}".format(svc=service["service_name"])
            data = {"service_name": new_svc_name, "service_url": new_svc_url}
            resp = utils.test_request(self, self.update_method, path, json=data, expect_errors=True,
                                      headers=self.json_headers, cookies=self.cookies)
            utils.check_response_basic_info(resp, 409, expected_method=self.update_method)
        finally:
            utils.TestSetup.delete_TestService(self, override_service_name=new_svc_name)

    @runner.MAGPIE_TEST_SERVICES
    def test_PatchService_NoUpdateInfo(self):
        """
        Verify that update operation of service raises when no update information is provided.

        Both omitted (empty body) information, or identical one to already defined values in the current service are
        handled the same way in this case (no update detail provided).
        """
        svc_name = "unittest-test-thredds"
        svc_type = ServiceTHREDDS.service_type
        utils.TestSetup.delete_TestService(self, override_service_name=svc_name)
        body = utils.TestSetup.create_TestService(self, override_service_name=svc_name, override_service_type=svc_type)
        svc_url = body["service"]["service_url"]
        path = "/services/{}".format(svc_name)

        # apply basic config update just to ensure it is evaluated with anything other than None/null
        svc_config = {"ignore_prefix": "dont-care"}
        data = {"service_name": svc_name, "configuration": svc_config}
        resp = utils.test_request(self, self.update_method, path, data=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method=self.update_method)
        if TestVersion(self.version) >= TestVersion("3.21.0"):
            # obtain full configuration (with non-provided defaults included) to attempt update with exact value
            svc_config = body["service"]["configuration"]

        # test case of omitted update fields
        resp = utils.test_request(self, self.update_method, path, data={}, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 400, expected_method=self.update_method)

        # test cases where same details as current service should raise
        tests_same_data = [
            {"service_name": svc_name},
            {"service_name": svc_name, "service_url": svc_url},
            {"service_url": svc_url},
            {"service_name": svc_name, "configuration": svc_config},
            {"service_url": svc_url, "configuration": svc_config},
            {"service_name": svc_name, "service_url": svc_url, "configuration": svc_config},
        ]
        for test_data in tests_same_data:
            resp = utils.test_request(self, self.update_method, path, data=test_data, expect_errors=True,
                                      headers=self.json_headers, cookies=self.cookies)
            utils.check_response_basic_info(resp, 400, expected_method=self.update_method,
                                            extra_message="Using update data: {}".format(test_data))

        # following a valid erasure of config, None update should indicate missing update values since already erased
        # leave 'service_name' in body although not modified to avoid pre-3.15 issue where config-only was not cleared
        erase_cfg_data = {"service_name": svc_name, "configuration": None}
        resp = utils.test_request(self, self.update_method, path, data=erase_cfg_data,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method=self.update_method)
        resp = utils.test_request(self, self.update_method, path, data=erase_cfg_data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 400, expected_method=self.update_method)

    @runner.MAGPIE_TEST_SERVICES
    def test_PatchService_UpdateConfigOnly(self):
        """
        Validate that an update of only the additional JSON configuration field is accepted.

        Updates should allow both modification or erasure of the configuration without any other field.

        .. versionchanged:: 3.21
            Newer versions report the full configuration including defaults for fields that were not provided.
        """
        # Prior to this version, config-only was refused (had to be combined with service name or url field)
        utils.warn_version(self, "update only service configuration field", "3.15", skip=True)

        svc_name = "unittest-test-thredds"
        svc_type = ServiceTHREDDS.service_type
        utils.TestSetup.delete_TestService(self, override_service_name=svc_name)
        utils.TestSetup.create_TestService(self, override_service_name=svc_name, override_service_type=svc_type)
        path = "/services/{}".format(svc_name)
        apply_config_data = {"configuration": {"ignore_prefix": "something"}}
        modif_config_data = {"configuration": {"ignore_prefix": "other", "file_patterns": [".+\\.nc"]}}
        erase_config_data = {"configuration": None}
        default_expected_fields = ["skip_prefix", "file_patterns", "data_type", "metadata_type"]
        custom_expected_fields = ["ignore_prefix"]

        resp = utils.test_request(self, self.update_method, path, data=apply_config_data,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method=self.update_method)
        if TestVersion(self.version) <= TestVersion("3.20.0"):
            utils.check_val_equal(body["service"]["configuration"], apply_config_data["configuration"], diff=True)
        else:
            for field in custom_expected_fields + default_expected_fields:
                utils.check_val_is_in(field, body["service"]["configuration"])
            post_ignore_prefix = apply_config_data["configuration"]["ignore_prefix"]
            body_ignore_prefix = body["service"]["configuration"]["ignore_prefix"]  # type: ignore
            utils.check_val_equal(body_ignore_prefix, post_ignore_prefix)

        resp = utils.test_request(self, self.update_method, path, data=modif_config_data,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method=self.update_method)
        if TestVersion(self.version) <= TestVersion("3.20.0"):
            utils.check_val_equal(body["service"]["configuration"], modif_config_data["configuration"], diff=True)
        else:
            for field in custom_expected_fields + default_expected_fields:
                utils.check_val_is_in(field, body["service"]["configuration"])
            for field in modif_config_data["configuration"]:
                post_field = modif_config_data["configuration"][field]
                body_field = body["service"]["configuration"][field]  # type: ignore
                utils.check_val_equal(body_field, post_field)

        resp = utils.test_request(self, self.update_method, path, data=erase_config_data,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method=self.update_method)
        if TestVersion(self.version) <= TestVersion("3.20.0"):
            utils.check_val_equal(body["service"]["configuration"], None, diff=True,
                                  msg="Erase should be allowed with explicit None (null) JSON configuration.")
        else:
            for field in default_expected_fields:
                utils.check_val_is_in(field, body["service"]["configuration"])
            for field in custom_expected_fields:
                utils.check_val_not_in(field, body["service"]["configuration"])

            class MockServiceResource(object):
                configuration = None

            default_thredds_config = ServiceTHREDDS(MockServiceResource(), None).get_config()  # type: ignore
            utils.check_val_equal(body["service"]["configuration"], default_thredds_config, diff=True,
                                  msg="JSON configuration following explicit None (null) erase should use default.")

    @runner.MAGPIE_TEST_SERVICES
    def test_PatchService_UpdateNonConfigurable(self):
        """
        Services defined as not configurable should fail update request with provided configuration.
        """
        utils.warn_version(self, "update service configuration on non-configurable implementation", "3.21", skip=True)

        svc_name = "test-service-no-config"
        svc_type = ServiceAPI.service_type
        utils.TestSetup.delete_TestService(self, override_service_name=svc_name)
        utils.TestSetup.create_TestService(self, override_service_name=svc_name, override_service_type=svc_type)

        path = "/services/{}".format(svc_name)
        for config in [None, {}, {"value": "test"}]:
            data = {"configuration": config}
            resp = utils.test_request(self, self.update_method, path, data=data, expect_errors=True,
                                      headers=self.json_headers, cookies=self.cookies)
            utils.check_response_basic_info(resp, 400, expected_method=self.update_method)

    @runner.MAGPIE_TEST_SERVICES
    def test_PatchService_ReservedKeyword_Types(self):
        """
        Verify that update operation on reserved keyword ``types`` on path ``/services/types`` raises.

        Because path ``/services/types`` is not the same configuration as ``'/services/{service_name}``
        (actually two different routes), the forbidden test case is not even applicable here (missing occurs before).
        The update HTTP method should directly be missing (404/405 according to version).
        """
        # try to PATCH on 'types' path should raise the error
        data = {"service_name": "dummy", "service_url": "dummy"}
        resp = utils.test_request(self, self.update_method, "/services/types", json=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)

        code = 404  # before update did not exist, path was not found
        if TestVersion(self.version) >= TestVersion("0.9.5"):
            code = 405  # directly interpreted as expected path `/services/types` behaviour, so method not allowed
        utils.check_response_basic_info(resp, expected_code=code, expected_method=self.update_method)

        utils.warn_version(self, "check for update service named 'types'", "0.9.1", skip=True)
        # try to PUT on valid service with new name 'types' should raise the error
        utils.TestSetup.create_TestService(self)
        path = "/services/{}".format(self.test_service_name)
        data = {"service_name": "types"}
        resp = utils.test_request(self, self.update_method, path, data=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        code = 400  # before considered as bad request value
        if TestVersion(self.version) >= TestVersion("2.0.0"):
            code = 403  # later version distinguish with more explicit forbidden
        body = utils.check_response_basic_info(resp, code, expected_method=self.update_method)  # forbidden name 'types'
        utils.check_val_is_in("'types'", body["detail"])  # validate error message specific to this keyword

    @runner.MAGPIE_TEST_SERVICES
    def test_GetService_ResponseFormat(self):
        utils.TestSetup.create_TestService(self)
        path = "/services/{svc}".format(svc=self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        if TestVersion(self.version) < TestVersion("0.9.1"):
            utils.check_val_is_in(self.test_service_name, body)
            svc_info = body[self.test_service_name]
            utils.check_val_type(svc_info, dict)
        else:
            utils.check_val_is_in("service", body)
            svc_info = body["service"]
            utils.check_val_type(svc_info, dict)
            utils.check_val_is_in("resource_child_allowed", svc_info)
            utils.check_val_is_in("resource_types_allowed", svc_info)
            utils.check_val_type(svc_info["resource_child_allowed"], bool)
            utils.check_val_type(svc_info["resource_types_allowed"], list)
            if svc_info["resource_child_allowed"]:
                svc_type = svc_info["service_type"]
                allowed_res_type_names = SERVICE_TYPE_DICT[svc_type].resource_type_names
                utils.check_all_equal(svc_info["resource_types_allowed"], allowed_res_type_names)
            else:
                utils.check_val_equal(len(svc_info["resource_types_allowed"]), 0)
        utils.check_val_not_in("resources", svc_info, msg="Must only provide summary details, not full resource tree.")
        utils.check_val_is_in("resource_id", svc_info)
        utils.check_val_is_in("service_name", svc_info)
        utils.check_val_is_in("service_type", svc_info)
        utils.check_val_is_in("public_url", svc_info)
        utils.check_val_is_in("permission_names", svc_info)
        utils.check_val_type(svc_info["resource_id"], int)
        utils.check_val_type(svc_info["service_name"], six.string_types)
        utils.check_val_type(svc_info["service_type"], six.string_types)
        utils.check_val_type(svc_info["public_url"], six.string_types)
        utils.check_val_type(svc_info["permission_names"], list)
        if TestVersion(self.version) >= TestVersion("0.7.0"):
            utils.check_val_is_in("service_sync_type", svc_info)
            utils.check_val_type(svc_info["service_sync_type"], utils.OPTIONAL_STRING_TYPES)

    @runner.MAGPIE_TEST_SERVICES
    def test_GetServiceTypes_ResponseFormat(self):
        utils.warn_version(self, "get service types", "0.9.1", skip=True)

        resp = utils.test_request(self, "GET", "/services/types", headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("service_types", body)
        utils.check_val_type(body["service_types"], list)
        utils.check_all_equal(body["service_types"], list(SERVICE_TYPE_DICT.keys()), any_order=True)

    @runner.MAGPIE_TEST_SERVICES
    def test_GetServiceTypeResources_ResponseFormat(self):
        utils.warn_version(self, "get service type resources", "0.9.1", skip=True)

        utils.TestSetup.create_TestService(self)
        path = "/services/types/{svc_type}/resources".format(svc_type=self.test_service_type)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in("resource_types", body)
        utils.check_val_type(body["resource_types"], list)
        utils.check_val_equal(len(body["resource_types"]) > 0, True)
        for rt in body["resource_types"]:  # type: JSON
            utils.check_val_type(rt, dict)
            utils.check_val_is_in("resource_type", rt)
            utils.check_val_is_in("resource_child_allowed", rt)
            utils.check_val_is_in("permission_names", rt)
            utils.check_val_type(rt["resource_type"], six.string_types)
            utils.check_val_type(rt["resource_child_allowed"], bool)
            utils.check_val_type(rt["permission_names"], list)
            for p in rt["permission_names"]:
                utils.check_val_type(p, six.string_types)
            utils.check_val_is_in(rt["resource_type"], RESOURCE_TYPE_DICT)

    @runner.MAGPIE_TEST_SERVICES
    def test_GetServiceTypeResources_CheckValues(self):
        utils.warn_version(self, "get service type resources", "0.9.1", skip=True)

        if TestVersion(self.version) >= TestVersion("3.1"):
            thredds_perms = [Permission.BROWSE.value, Permission.READ.value, Permission.WRITE.value]
        else:
            thredds_perms = [Permission.READ.value, Permission.WRITE.value]

        # evaluate different types of services
        for svc_type, svc_res_info in [
            # recursive child resource allowed
            (ServiceAPI.service_type,
                {"route": {
                    "perms": [Permission.READ.value, Permission.WRITE.value,
                              "read-match", "write-match"],  # backward compatibility
                    "child": True}}),
            # child resource allowed only for specific types
            (ServiceTHREDDS.service_type,
                {"directory": {
                    "perms": thredds_perms,
                    "child": True},
                 "file": {
                     "perms": thredds_perms,
                     "child": False}}),
            # no child allowed
            (ServiceAccess.service_type, {}),
        ]:
            # test response details
            path = "/services/types/{}/resources".format(svc_type)
            resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
            body = utils.check_response_basic_info(resp, 200, expected_method="GET")
            utils.check_val_type(body["resource_types"], list)
            utils.check_val_equal(len(body["resource_types"]), len(svc_res_info))
            for r in body["resource_types"]:  # type: JSON
                utils.check_val_is_in(r["resource_type"], svc_res_info)
                r_type = svc_res_info[r["resource_type"]]
                utils.check_val_equal(r["resource_child_allowed"], r_type["child"])
                r_perms = utils.TestSetup.get_PermissionNames(self, r_type["perms"], combinations=True)
                utils.check_all_equal(r["permission_names"], r_perms, any_order=True)

    @runner.MAGPIE_TEST_SERVICES
    def test_GetServiceResources(self):
        utils.TestSetup.create_TestService(self)
        utils.TestSetup.create_TestServiceResource(self)
        path = "/services/{svc}/resources".format(svc=self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        utils.check_val_is_in(self.test_service_name, body)
        svc_dict = body[self.test_service_name]
        utils.TestSetup.check_ServiceFormat(self, svc_dict)

    @runner.MAGPIE_TEST_SERVICES
    def test_GetServicePermissions(self):
        services_list = utils.TestSetup.get_RegisteredServicesList(self)

        for svc in services_list:
            svc_name = svc["service_name"]
            service_perms = [p.value for p in SERVICE_TYPE_DICT[svc["service_type"]].permissions]
            service_perms = utils.TestSetup.get_PermissionNames(self, service_perms, combinations=True)
            path = "/services/{svc}/permissions".format(svc=svc_name)
            resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
            body = utils.check_response_basic_info(resp, 200, expected_method="GET")
            utils.check_val_is_in("permission_names", body)
            utils.check_val_type(body["permission_names"], list)
            utils.check_all_equal(body["permission_names"], service_perms, any_order=True)

    @runner.MAGPIE_TEST_SERVICES
    def test_PostServiceResources_DirectResource_NoParentID(self):
        utils.TestSetup.create_TestService(self)
        resources_prior = utils.TestSetup.get_TestServiceDirectResources(self)
        resources_prior_ids = [res["resource_id"] for res in resources_prior]
        body = utils.TestSetup.create_TestServiceResource(self)
        body = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        utils.check_val_is_in("resource_id", body)
        utils.check_val_is_in("resource_name", body)
        utils.check_val_is_in("resource_type", body)
        utils.check_val_not_in(body["resource_id"], resources_prior_ids)
        utils.check_val_equal(body["resource_name"], self.test_resource_name)
        utils.check_val_equal(body["resource_type"], self.test_resource_type)

    @runner.MAGPIE_TEST_SERVICES
    def test_PostServiceResources_DirectResource_WithParentID(self):
        utils.TestSetup.create_TestService(self)
        resources_prior = utils.TestSetup.get_TestServiceDirectResources(self)
        resources_prior_ids = [res["resource_id"] for res in resources_prior]
        service_id = utils.TestSetup.get_ExistingTestServiceInfo(self)["resource_id"]
        data = {
            "parent_id": service_id,
            "resource_name": self.test_resource_name,
            "resource_type": self.test_resource_type,
        }
        body = utils.TestSetup.create_TestServiceResource(self, override_data=data)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        utils.check_val_is_in("resource_id", info)
        utils.check_val_is_in("resource_name", info)
        utils.check_val_is_in("resource_type", info)
        utils.check_val_not_in(info["resource_id"], resources_prior_ids)
        utils.check_val_equal(info["resource_name"], self.test_resource_name)
        utils.check_val_equal(info["resource_type"], self.test_resource_type)

    @runner.MAGPIE_TEST_SERVICES
    def test_PostServiceResources_ChildrenResource_ParentID(self):
        """
        Verify valid use case of children resource created under service's children resource with appropriate parent-ID.

        .. seealso::
            - :meth:`Interface_MagpieAPI_AdminAuth.test_PostServiceResources_ChildrenResource_ParentID_InvalidRoot`
        """
        # create the direct resource
        body = utils.TestSetup.create_TestServiceResource(self)
        resources = utils.TestSetup.get_TestServiceDirectResources(self)
        resources_ids = [res["resource_id"] for res in resources]
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        test_resource_id = info["resource_id"]
        utils.check_val_is_in(test_resource_id, resources_ids,
                              msg="service resource must exist to create child resource")

        # create the child resource under the direct resource and validate response info
        child_resource_name = self.test_resource_name + "-children"
        override_data = {
            "resource_name": child_resource_name,
            "resource_type": self.test_resource_type,
            "parent_id": test_resource_id
        }
        body = utils.TestSetup.create_TestServiceResource(self, override_data=override_data)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        utils.check_val_is_in("resource_id", info)
        utils.check_val_not_in(info["resource_id"], resources_ids)
        utils.check_val_is_in("resource_name", info)
        utils.check_val_equal(info["resource_name"], child_resource_name)
        utils.check_val_is_in("resource_type", info)
        utils.check_val_equal(info["resource_type"], self.test_resource_type)

        # validate created child resource info
        service_root_id = utils.TestSetup.get_ExistingTestServiceInfo(self)["resource_id"]
        child_resource_id = info["resource_id"]
        path = "/resources/{res_id}".format(res_id=child_resource_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        if TestVersion(self.version) >= TestVersion("0.9.2"):
            resource_body = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        else:
            utils.check_val_is_in(str(child_resource_id), body)
            resource_body = body[str(child_resource_id)]
        utils.check_val_equal(resource_body["root_service_id"], service_root_id)
        utils.check_val_equal(resource_body["parent_id"], test_resource_id)
        utils.check_val_equal(resource_body["resource_id"], child_resource_id)
        utils.check_val_equal(resource_body["resource_name"], child_resource_name)
        utils.check_val_equal(resource_body["resource_type"], self.test_resource_type)
        utils.check_val_type(resource_body["children"], dict)
        utils.check_val_equal(len(resource_body["children"]), 0)

    @runner.MAGPIE_TEST_SERVICES
    def test_PostServiceResources_ChildrenResource_ParentID_InvalidRoot(self):
        """
        Ensure that providing ``parent_id`` corresponding to a resource *not* nested under the service represented by
        ``service_name`` in request path is validated preemptively to resource creation.

        .. seealso::
            :meth:`Interface_MagpieAPI_AdminAuth.test_PostServiceResources_ChildrenResource_ParentID`
        """
        utils.warn_version(self, "request service matches 'parent_id' resource's root-service", "2.0.0", skip=True)

        body = utils.TestSetup.create_TestService(self)
        utils.TestSetup.get_ResourceInfo(self, override_body=body)
        other_svc_name = "service-random-other"
        utils.TestSetup.delete_TestService(self, override_service_name=other_svc_name)
        body = utils.TestSetup.create_TestServiceResource(self, override_service_name=other_svc_name)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)

        path = "/services/{}/resources".format(self.test_service_name)
        data = {
            "resource_name": "resource-random-other",
            "resource_type": self.test_resource_type,
            "parent_id": info["resource_id"],  # resource not under 'test_service_name'
        }
        resp = utils.test_request(self, "POST", path, data=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        code = 403 if TestVersion(self.version) >= TestVersion("3.0") else 400
        body = utils.check_response_basic_info(resp, code, expected_method="POST")
        utils.check_error_param_structure(body, version=self.version, param_compare_exists=True, param_name="parent_id")

    @runner.MAGPIE_TEST_SERVICES
    def test_PostServiceResources_DirectResource_Conflict(self):
        utils.TestSetup.create_TestServiceResource(self)
        path = "/services/{svc}/resources".format(svc=self.test_service_name)
        data = {"resource_name": self.test_resource_name, "resource_type": self.test_resource_type}
        resp = utils.test_request(self, "POST", path, data=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 409, expected_method="POST")
        utils.check_error_param_structure(body, version=self.version,
                                          is_param_value_literal_unicode=True, param_compare_exists=True,
                                          param_value=self.test_resource_name, param_name="resource_name")

    @runner.MAGPIE_TEST_RESOURCES
    def test_PostServiceResources_ScopedName(self):
        """
        Validate that scoped names are allowed for :term:`Service` and :term:`Resource` operations.
        """
        utils.warn_version(self, "resource name with scoping", "3.21.0", skip=True)
        scope = "test:"
        scope_svc = scope + self.test_service_name
        scope_res = scope + self.test_resource_name
        utils.TestSetup.delete_TestService(self, override_service_name=scope_svc)
        body = utils.TestSetup.create_TestServiceResource(self,
                                                          override_service_name=scope_svc,
                                                          override_resource_name=scope_res)
        res_info = utils.TestSetup.get_ResourceInfo(self, override_body=body, full_detail=True)
        utils.check_val_equal(res_info["resource_name"], scope_res)

        # explicit check of GET to validate scoped names in path are supported
        svc_info = utils.TestSetup.get_ExistingTestServiceInfo(self, override_service_name=scope_svc)
        utils.check_val_equal(svc_info["service_name"], scope_svc)

        # check that second POST also properly detects scoped resource name
        data = {
            "resource_name": scope_res,
            "resource_type": self.test_resource_type,
            "parent_id": res_info["parent_id"],
        }
        resp = utils.test_request(self, "POST", "/resources", json=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 409, expected_method="POST")

        # explicit check of DELETE to validate it is also supported
        utils.TestSetup.delete_TestService(self, override_service_name=scope_svc)

    @runner.MAGPIE_TEST_SERVICES
    @runner.MAGPIE_TEST_DEFAULTS
    def test_ValidateDefaultServiceProviders(self):
        """
        Validate that providers defined in sample ``config/providers.cfg`` are registered at startup.

        .. versionchanged:: 3.22
            For :term:`Service` types that allow ``GetCapabilities`` :term:`Permission`, it was expected that
            they automatically set it to be allowed for ``MAGPIE_ANONYMOUS_USER``. This caused problems
            when the inverse operation (deny) is required since ``MAGPIE_ANONYMOUS_USER`` cannot be modified
            from the API and :term:`Direct Permissions` has higher priority over :term:`Inherited Permissions`,
            making it possible to revert with any inherited :term:`Group` :term:`Permission`.
            This behaviour is not automatically applied in following versions.
        """
        services_list = utils.TestSetup.get_RegisteredServicesList(self)

        # ensure that registered services information are all matching the providers in config file
        # ignore registered services not from providers as they are not explicitly required from the config
        for svc in services_list:
            svc_name = svc["service_name"]
            if svc_name in self.test_services_info:
                utils.check_val_equal(svc["service_type"], self.test_services_info[svc_name]["type"])
                p_url = utils.get_parsed_url(self)
                # private service URL should match format of Magpie (schema/host)
                # default use '${HOSTNAME}' with predefined ports, therefore only employ the literal hostname
                svc_url = self.test_services_info[svc_name]["url"].replace("${HOSTNAME}", p_url.hostname)
                utils.check_val_equal(svc["service_url"], svc_url)
                # public service URL should match configured Twitcher URL
                #   since the only way to validate that exactly the same hostname+port where employed are to derive
                #   the value from the same config, there is no advantage to test against the same procedure here...
                #   instead, only check that the URL minimally contains service path detail and is not Magpie URL
                svc_parsed_url = urlparse(svc["public_url"])
                utils.check_val_true(svc_parsed_url.path.endswith("/" + svc_name))
                utils.check_val_not_equal(svc_parsed_url.netloc, p_url.netloc,
                                          msg="Public URL cannot be under Magpie. Error in service:\n{}".format(svc))

        # ensure that no providers are missing from registered services
        registered_svc_names = [svc["service_name"] for svc in services_list]
        for svc_name in self.test_services_info:
            utils.check_val_is_in(svc_name, registered_svc_names)

        # ensure that 'getcapabilities' permission is given to anonymous for applicable services
        # ignore extra services not in providers configuration that *could* be in the tested database
        anonymous = get_constant("MAGPIE_ANONYMOUS_USER")
        services_list_getcap = [svc for svc in services_list
                                if "getcapabilities" in svc["permission_names"]
                                and svc["service_name"] in self.test_services_info]
        path = "/users/{usr}/services".format(usr=anonymous)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp, 200, expected_method="GET")
        services_body = body["services"]  # type: JSON
        for svc in services_list_getcap:
            svc_name = svc["service_name"]
            svc_type = svc["service_type"]
            msg = "Service '{name}' of type '{type}' is expected to have '{perm}' permissions for user '{usr}'.".format(
                name=svc_name, type=svc_type, perm="getcapabilities", usr=anonymous
            )
            if TestVersion(self.version) <= TestVersion("3.21"):
                utils.check_val_is_in(svc_name, services_body[svc_type], msg=msg)
                utils.check_val_is_in("getcapabilities", services_body[svc_type][svc_name]["permission_names"])  # noqa
            else:
                if svc_type not in services_body or svc_name not in services_body[svc_type]:
                    continue  # no permission applied, service not returned is valid
                # example 'permission.cfg' adds 'getcapabilities' for some services
                # make sure at least it is not directly on anonymous *USER*
                svc_info = services_body[svc_type][svc_name]
                if svc_info["permissions"]:  # valid if no permission otherwise
                    for perm in svc_info["permissions"]:
                        utils.check_val_not_equal(perm["type"], PermissionType.DIRECT.value)  # noqa

    @runner.MAGPIE_TEST_RESOURCES
    def test_GetResources_ResponseFormat(self):
        utils.TestSetup.create_TestServiceResource(self)

        resp = utils.test_request(self, "GET", "/resources", headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resources", body)
        utils.check_val_type(body["resources"], dict)
        for service_type in body["resources"]:
            utils.check_val_type(body["resources"][service_type], dict)
            for resource_name in body["resources"][service_type]:
                resource = body["resources"][service_type][resource_name]  # type: JSON
                # top level resource is a service, should have corresponding details
                utils.check_val_is_in("resource_id", resource)
                utils.check_val_is_in("public_url", resource)
                utils.check_val_not_in("service_url", resource)  # explicitly omitted for this route
                utils.check_val_is_in("service_name", resource)
                utils.check_val_is_in("service_type", resource)
                utils.check_val_is_in("permission_names", resource)
                utils.check_val_type(resource["resource_id"], int)
                utils.check_val_type(resource["public_url"], six.string_types)
                utils.check_val_type(resource["service_name"], six.string_types)
                utils.check_val_type(resource["service_type"], six.string_types)
                utils.check_val_type(resource["permission_names"], list)
                if TestVersion(self.version) >= TestVersion("2.0.0"):
                    utils.check_val_not_equal(len(resource["permission_names"]), 0,
                                              msg="Resource route must always provide its applicable permissions.")
                    service_perms = [p.value for p in SERVICE_TYPE_DICT[resource["service_type"]].permissions]
                    service_perms = utils.TestSetup.get_PermissionNames(self, service_perms, combinations=True)
                    utils.check_all_equal(resource["permission_names"], service_perms, any_order=True)
                # children resources
                utils.check_val_is_in("resources", resource)
                children = resource["resources"]  # type: Dict[int, JSON]
                utils.check_val_type(children, dict)
                for res_id, child in children.items():
                    # test only one just to be sure of recursive nature (should have at least one from TestSetup)
                    # lower level resources are not services, therefore should not have those details
                    utils.check_val_not_in("public_url", child)
                    utils.check_val_not_in("service_url", child)
                    utils.check_val_not_in("service_name", child)
                    utils.check_val_not_in("service_type", child)
                    utils.check_val_is_in("resource_id", child)
                    utils.check_val_is_in("resource_name", child)
                    utils.check_val_is_in("resource_type", child)
                    utils.check_val_is_in("permission_names", child)
                    utils.check_val_type(child["resource_id"], int)
                    utils.check_val_type(child["resource_name"], six.string_types)
                    utils.check_val_type(child["resource_type"], six.string_types)
                    utils.check_val_type(child["permission_names"], list)
                    utils.check_val_equal(str(child["resource_id"]), res_id,
                                          msg="Key resource ID must match object's value, although of different types.")
                    if TestVersion(self.version) >= TestVersion("2.0.0"):
                        utils.check_val_not_equal(len(child["permission_names"]), 0,
                                                  msg="Resource route must always provide its applicable permissions.")
                    break  # stop after one

    @runner.MAGPIE_TEST_RESOURCES
    def test_PostResources_DirectServiceResource(self):
        utils.TestSetup.create_TestService(self)
        service_info = utils.TestSetup.get_ExistingTestServiceInfo(self)
        service_resource_id = service_info["resource_id"]

        data = {
            "resource_name": self.test_resource_name,
            "resource_display_name": self.test_resource_name,
            "resource_type": self.test_resource_type,
            "parent_id": service_resource_id
        }
        resp = utils.test_request(self, "POST", "/resources",
                                  headers=self.json_headers, cookies=self.cookies, json=data)
        body = utils.check_response_basic_info(resp, 201, expected_method="POST")
        utils.TestSetup.check_ResourceStructure(self, body, self.test_resource_name, self.test_resource_type)

    @runner.MAGPIE_TEST_RESOURCES
    def test_PostResources_DirectServiceResourceOptional(self):
        utils.TestSetup.create_TestService(self)
        service_info = utils.TestSetup.get_ExistingTestServiceInfo(self)
        service_resource_id = service_info["resource_id"]

        data = {
            "resource_name": self.test_resource_name,
            # resource_display_name should default to self.test_resource_name,
            "resource_type": self.test_resource_type,
            "parent_id": service_resource_id
        }
        resp = utils.test_request(self, "POST", "/resources",
                                  headers=self.json_headers, cookies=self.cookies, data=data)
        body = utils.check_response_basic_info(resp, 201, expected_method="POST")
        utils.TestSetup.check_ResourceStructure(self, body, self.test_resource_name, self.test_resource_type)

    @runner.MAGPIE_TEST_RESOURCES
    def test_PostResources_ChildrenResource(self):
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        direct_resource_id = info["resource_id"]

        data = {
            "resource_name": self.test_resource_name,
            "resource_display_name": self.test_resource_name,
            "resource_type": self.test_resource_type,
            "parent_id": direct_resource_id
        }
        resp = utils.test_request(self, "POST", "/resources",
                                  headers=self.json_headers, cookies=self.cookies, json=data)
        body = utils.check_response_basic_info(resp, 201, expected_method="POST")
        utils.TestSetup.check_ResourceStructure(self, body, self.test_resource_name, self.test_resource_type)

    @runner.MAGPIE_TEST_RESOURCES
    def test_PostResources_MissingParentID(self):
        data = {
            "resource_name": self.test_resource_name,
            "resource_type": self.test_resource_type,
        }
        resp = utils.test_request(self, "POST", "/resources",
                                  headers=self.json_headers, cookies=self.cookies, data=data, expect_errors=True)
        # pre-check of existing parameter in request added for 400, then value gets validated for processing 422
        code = 422
        none = repr(None)
        if TestVersion(self.version) >= TestVersion("2.0.0"):
            if TestVersion(self.version) < TestVersion("3.0"):
                code = 400
            none = None
        body = utils.check_response_basic_info(resp, code, expected_method="POST")
        utils.check_error_param_structure(body, version=self.version, param_name="parent_id", param_value=none)

    @runner.MAGPIE_TEST_RESOURCES
    def test_PostResources_ConflictName(self):
        utils.warn_version(self, "check resource name unique under parent", "2.0.0", skip=True)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body, full_detail=True)
        data = {
            "resource_name": self.test_resource_name,
            "resource_type": self.test_resource_type,
            "parent_id": info["parent_id"],
        }
        resp = utils.test_request(self, "POST", "/resources", json=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 409, expected_method="POST")

    @runner.MAGPIE_TEST_SERVICES
    @runner.MAGPIE_TEST_RESOURCES
    def test_GetServiceResource_ResponseFormat_ChildrenNested(self):
        self.run_GetResource_ResponseFormat_ChildrenNested(True)

    @runner.MAGPIE_TEST_RESOURCES
    def test_GetResource_ResponseFormat_ChildrenNested(self):
        self.run_GetResource_ResponseFormat_ChildrenNested(False)

    @runner.MAGPIE_TEST_RESOURCES
    def run_GetResource_ResponseFormat_ChildrenNested(self, prefix_service_path):
        # type: (bool) -> None
        """
        Test format of nested resource tree.

        Test structure::

            svc
              res1
                res3
              res2
        """
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body, full_detail=True)
        svc_id = info["parent_id"]
        res1_id = info["resource_id"]
        res_name = self.test_resource_name + "-other"
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=svc_id, override_resource_name=res_name)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res2_id = info["resource_id"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=res1_id)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res3_id = info["resource_id"]

        prefix_path = "/services/{}".format(self.test_service_name) if prefix_service_path else ""
        path = "{}/resources/{}".format(prefix_path, svc_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resource", body)

        def check_resource_node(res_body, res_id, parent_id, root_id, perms, children_id):
            # type: (JSON, Optional[int], Optional[int], Optional[int], List[Permission], Optional[List[int]]) -> None
            utils.check_val_type(res_body, dict)
            utils.check_val_is_in("resource_name", res_body)
            utils.check_val_type(res_body["resource_name"], six.string_types)
            if TestVersion(self.version) >= TestVersion("0.7.0"):
                utils.check_val_is_in("resource_display_name", res_body)
                utils.check_val_type(res_body["resource_display_name"], six.string_types)
            utils.check_val_is_in("resource_id", res_body)
            utils.check_val_type(res_body["resource_id"], int)
            utils.check_val_equal(res_body["resource_id"], res_id)
            utils.check_val_is_in("parent_id", res_body)
            utils.check_val_equal(res_body["parent_id"], parent_id)
            if TestVersion(self.version) >= TestVersion("0.5.1"):
                utils.check_val_is_in("root_service_id", res_body)
                utils.check_val_equal(res_body["root_service_id"], root_id)
            utils.check_val_is_in("permission_names", res_body)
            utils.check_val_type(res_body["permission_names"], list)
            expect_perms = utils.TestSetup.get_PermissionNames(self, perms, combinations=True)
            utils.check_all_equal(res_body["permission_names"], expect_perms, any_order=True)
            utils.check_val_is_in("children", res_body)
            utils.check_val_type(res_body["children"], dict)
            if children_id is None:
                utils.check_val_equal(len(res_body["children"]), 0)
            else:
                utils.check_val_equal(len(res_body["children"]), len(children_id))
                for child_id in children_id:
                    utils.check_val_is_in(str(child_id), res_body["children"])

        # check details of every resource in tree
        svc_perms = SERVICE_TYPE_DICT[self.test_service_type].permissions
        res_perms = SERVICE_TYPE_DICT[self.test_service_type].get_resource_permissions(self.test_resource_type)
        check_resource_node(body["resource"], svc_id, None, None, svc_perms, [res1_id, res2_id])
        svc_body = body["resource"]  # type: JSON
        res1_body = svc_body["children"][str(res1_id)]  # type: JSON
        res2_body = svc_body["children"][str(res2_id)]  # type: JSON
        check_resource_node(res1_body, res1_id, svc_id, svc_id, res_perms, [res3_id])
        check_resource_node(res2_body, res2_id, svc_id, svc_id, res_perms, None)
        res3_body = res1_body["children"][str(res3_id)]
        check_resource_node(res3_body, res3_id, res1_id, svc_id, res_perms, None)

    @runner.MAGPIE_TEST_SERVICES
    @runner.MAGPIE_TEST_RESOURCES
    def test_GetServiceResource_ResponseFormat_ParentNested_NormalAndInvert(self):
        self.run_GetResource_ResponseFormat_ParentNested_NormalAndInvert(True)

    @runner.MAGPIE_TEST_RESOURCES
    def test_GetResource_ResponseFormat_ParentNested_NormalAndInvert(self):
        self.run_GetResource_ResponseFormat_ParentNested_NormalAndInvert(False)

    @runner.MAGPIE_TEST_RESOURCES
    def run_GetResource_ResponseFormat_ParentNested_NormalAndInvert(self, prefix_service_path):
        # type: (bool) -> None
        """
        Test format of nested resource tree.

        Test structure::

            svc1
              res1
              res2
                res3
                  res4
        """
        utils.warn_version(self, "parent resources under resource with nested format", "3.23", skip=True)

        svc1_name = "test-thredds-parent-nested"
        type_dir = Directory.resource_type_name
        type_file = File.resource_type_name
        # last resource not used, but created to check last resource condition
        svc1_id, res2_id, res3_id, _ = utils.TestSetup.create_TestServiceResourceTree(
            self,
            override_service_name=svc1_name, override_service_type=ServiceTHREDDS.service_type,
            override_resource_names=["res" + str(i) for i in range(2, 5)],
            override_resource_types=[type_dir, type_dir, type_file],
            override_exist=True,
        )
        # extra sibling resource not checked, but just to make sure that it doesn't appear somewhere else
        # all nested parent object should only contain 1 resource
        utils.TestSetup.create_TestResource(self, parent_resource_id=svc1_id, override_resource_type=type_file)

        prefix_path = "/services/{}".format(svc1_name) if prefix_service_path else ""
        path = "{}/resources/{}".format(prefix_path, res3_id)
        query = {"parent": "true"}
        body = utils.test_request(self, "GET", path, params=query, headers=self.json_headers, cookies=self.cookies)
        info = utils.check_response_basic_info(body)  # type: JSON

        utils.check_val_is_in("resource", info)
        utils.check_val_not_in("children", info["resource"])
        utils.check_val_is_in("parent", info["resource"])
        utils.check_val_equal(len(info["resource"]["parent"]), 1)
        utils.check_val_equal(info["resource"]["resource_id"], res3_id)
        utils.check_val_equal(info["resource"]["parent_id"], res2_id)
        utils.check_val_equal(info["resource"]["root_service_id"], svc1_id)
        utils.check_val_is_in(str(res2_id), info["resource"]["parent"])
        res_parents = info["resource"]["parent"]  # type: JSON
        res2_parent = res_parents[str(res2_id)]
        utils.check_val_not_in("children", res2_parent)
        utils.check_val_is_in("parent", res2_parent)
        utils.check_val_equal(len(res2_parent["parent"]), 1)
        utils.check_val_equal(res2_parent["resource_id"], res2_id)
        utils.check_val_equal(res2_parent["parent_id"], svc1_id)
        utils.check_val_equal(res2_parent["root_service_id"], svc1_id)
        utils.check_val_is_in(str(svc1_id), res2_parent["parent"])
        res2_parents = res2_parent["parent"]  # type: JSON
        svc1_parent = res2_parents[str(svc1_id)]  # type: JSON
        utils.check_val_not_in("children", svc1_parent)
        utils.check_val_is_in("parent", svc1_parent)
        utils.check_val_equal(len(svc1_parent["parent"]), 0)
        utils.check_val_type(svc1_parent["parent"], dict)
        utils.check_val_equal(svc1_parent["resource_id"], svc1_id)
        utils.check_val_equal(svc1_parent["parent_id"], None)
        utils.check_val_equal(svc1_parent["root_service_id"], None)

        # verify inverted "parent" that should still make use of "children" field, since inverted
        path = "{}/resources/{}".format(prefix_path, res3_id)
        query = {"parent": "true", "invert": "true"}
        body = utils.test_request(self, "GET", path, params=query, headers=self.json_headers, cookies=self.cookies)
        info = utils.check_response_basic_info(body)  # type: JSON

        err_one = (
            "Even if service has more than one child resource, using parent query should only list "
            "single child of the branch that leads to requested resource."
        )
        err_last = (
            "Even if requested resource has a child, it is not returned because parent query "
            "indicates it is the deepest resource for which to list its parents."
        )
        utils.check_val_is_in("resource", info)
        utils.check_val_not_in("parent", info["resource"])
        utils.check_val_is_in("children", info["resource"])
        utils.check_val_equal(len(info["resource"]["children"]), 1, msg=err_one)
        utils.check_val_equal(info["resource"]["resource_id"], svc1_id)
        utils.check_val_equal(info["resource"]["parent_id"], None)
        utils.check_val_equal(info["resource"]["root_service_id"], None)
        utils.check_val_is_in(str(res2_id), info["resource"]["children"])
        svc1_children = info["resource"]["children"]  # type: JSON
        res2_child = svc1_children[str(res2_id)]
        utils.check_val_not_in("parent", res2_child)
        utils.check_val_is_in("children", res2_child)
        utils.check_val_equal(len(res2_child["children"]), 1, msg=err_one)
        utils.check_val_equal(res2_child["resource_id"], res2_id)
        utils.check_val_equal(res2_child["parent_id"], svc1_id)
        utils.check_val_equal(res2_child["root_service_id"], svc1_id)
        utils.check_val_is_in(str(res3_id), res2_child["children"])
        res2_children = res2_child["children"]  # type: JSON
        res3_child = res2_children[str(res3_id)]  # type: JSON
        utils.check_val_not_in("parent", res3_child)
        utils.check_val_is_in("children", res3_child)
        utils.check_val_equal(len(res3_child["children"]), 0, msg=err_last)
        utils.check_val_type(res3_child["children"], dict)
        utils.check_val_equal(res3_child["resource_id"], res3_id)
        utils.check_val_equal(res3_child["parent_id"], res2_id)
        utils.check_val_equal(res3_child["root_service_id"], svc1_id)

    @runner.MAGPIE_TEST_SERVICES
    @runner.MAGPIE_TEST_RESOURCES
    def test_GetServiceResource_ResponseFormat_ParentListing_NormalAndInvert(self):
        self.run_GetResource_ResponseFormat_ParentListing_NormalAndInvert(True)

    @runner.MAGPIE_TEST_RESOURCES
    def test_GetResource_ResponseFormat_ParentListing_NormalAndInvert(self):
        self.run_GetResource_ResponseFormat_ParentListing_NormalAndInvert(False)

    @runner.MAGPIE_TEST_RESOURCES
    def run_GetResource_ResponseFormat_ParentListing_NormalAndInvert(self, prefix_service_path):
        # type: (bool) -> None
        """
        Test format of nested resource tree.

        Test structure::

            svc1
              res1
              res2
                res3
                  res4
        """
        utils.warn_version(self, "parent resources under resource with list format", "3.23", skip=True)

        svc1_name = "test-thredds-parent-listing"
        type_dir = Directory.resource_type_name
        type_file = File.resource_type_name
        # last resource not used, but created to check last resource condition
        svc1_id, res2_id, res3_id, _ = utils.TestSetup.create_TestServiceResourceTree(
            self,
            override_service_name=svc1_name, override_service_type=ServiceTHREDDS.service_type,
            override_resource_names=["res" + str(i) for i in range(2, 5)],
            override_resource_types=[type_dir, type_dir, type_file],
            override_exist=True,
        )
        # extra sibling resource not checked, but just to make sure that it doesn't appear somewhere else
        # all nested parent object should only contain 1 resource
        utils.TestSetup.create_TestResource(self, parent_resource_id=svc1_id, override_resource_type=type_file)

        prefix_path = "/services/{}".format(svc1_name) if prefix_service_path else ""
        path = "{}/resources/{}".format(prefix_path, res3_id)
        query = {"parent": "true", "flatten": "true"}
        body = utils.test_request(self, "GET", path, params=query, headers=self.json_headers, cookies=self.cookies)
        info = utils.check_response_basic_info(body)  # type: JSON

        utils.check_val_not_in("resource", info)
        utils.check_val_is_in("resources", info)
        utils.check_val_type(info["resources"], list)
        utils.check_val_equal(len(info["resources"]), 3, msg="Should not include child resource under requested one.")
        for res in info["resources"]:
            utils.check_val_type(res, dict)
            utils.check_val_not_in("children", res)
            utils.check_val_not_in("parent", res)
        utils.check_val_equal(info["resources"][0]["resource_id"], res3_id)
        utils.check_val_equal(info["resources"][0]["parent_id"], res2_id)
        utils.check_val_equal(info["resources"][0]["root_service_id"], svc1_id)
        utils.check_val_equal(info["resources"][1]["resource_id"], res2_id)
        utils.check_val_equal(info["resources"][1]["parent_id"], svc1_id)
        utils.check_val_equal(info["resources"][1]["root_service_id"], svc1_id)
        utils.check_val_equal(info["resources"][2]["resource_id"], svc1_id)
        utils.check_val_equal(info["resources"][2]["parent_id"], None)
        utils.check_val_equal(info["resources"][2]["root_service_id"], None)

        # verify inverted list ordering
        path = "{}/resources/{}".format(prefix_path, res3_id)
        query = {"parent": "true", "flatten": "true", "invert": "true"}
        body = utils.test_request(self, "GET", path, params=query, headers=self.json_headers, cookies=self.cookies)
        info = utils.check_response_basic_info(body)

        utils.check_val_not_in("resource", info)
        utils.check_val_is_in("resources", info)
        utils.check_val_type(info["resources"], list)
        utils.check_val_equal(len(info["resources"]), 3, msg="Should not include child resource under requested one.")
        for res in info["resources"]:
            utils.check_val_type(res, dict)
            utils.check_val_not_in("children", res)
            utils.check_val_not_in("parent", res)
        utils.check_val_equal(info["resources"][0]["resource_id"], svc1_id)
        utils.check_val_equal(info["resources"][0]["parent_id"], None)
        utils.check_val_equal(info["resources"][0]["root_service_id"], None)
        utils.check_val_equal(info["resources"][1]["resource_id"], res2_id)
        utils.check_val_equal(info["resources"][1]["parent_id"], svc1_id)
        utils.check_val_equal(info["resources"][1]["root_service_id"], svc1_id)
        utils.check_val_equal(info["resources"][2]["resource_id"], res3_id)
        utils.check_val_equal(info["resources"][2]["parent_id"], res2_id)
        utils.check_val_equal(info["resources"][2]["root_service_id"], svc1_id)

    @runner.MAGPIE_TEST_RESOURCES
    def test_UpdateResource(self):
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res_id = info["resource_id"]
        res_new_name = self.test_resource_name + "_new-name-updated"

        data = {"resource_name": res_new_name}
        path = "/resources/{res_id}".format(res_id=res_id)
        resp = utils.test_request(self, self.update_method, path, data=data,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method=self.update_method)

        body = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        info = utils.check_response_basic_info(body)
        utils.check_val_equal(info["resource"]["resource_name"], res_new_name)

    @runner.MAGPIE_TEST_RESOURCES
    def test_UpdateResource_MissingName(self):
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res_id = info["resource_id"]

        path = "/resources/{res_id}".format(res_id=res_id)
        resp = utils.test_request(self, self.update_method, path, data={}, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        code = 422 if TestVersion(self.version) >= TestVersion("3.0") else 400
        utils.check_response_basic_info(resp, code, expected_method=self.update_method)

    @runner.MAGPIE_TEST_RESOURCES
    def test_UpdateResource_SameName(self):
        utils.warn_version(self, "validate new resource name is different", "2.0.0", skip=True)
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res_id = info["resource_id"]

        data = {"resource_name": self.test_resource_name}
        path = "/resources/{res_id}".format(res_id=res_id)
        resp = utils.test_request(self, self.update_method, path, data=data, expect_errors=True,
                                  headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 400, expected_method=self.update_method)

    @runner.MAGPIE_TEST_RESOURCES
    def test_DeleteResource(self):
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        resource_id = info["resource_id"]

        path = "/resources/{res_id}".format(res_id=resource_id)
        resp = utils.test_request(self, "DELETE", path, headers=self.json_headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, 200, expected_method="DELETE")
        utils.TestSetup.check_NonExistingTestServiceResource(self)

    @runner.MAGPIE_TEST_RESOURCES
    def test_GetResourcePermissions_ResponseFormat(self):
        body = utils.TestSetup.create_TestServiceResource(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        svc_id = info["resource_id"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=svc_id)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res_id = info["resource_id"]

        svc_perms = SERVICE_TYPE_DICT[self.test_service_type].permissions
        expect_svc_perms = utils.TestSetup.get_PermissionNames(self, svc_perms, combinations=True)
        path = "/resources/{}/permissions".format(svc_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("permission_names", body)
        utils.check_val_type(body["permission_names"], list)
        utils.check_all_equal(body["permission_names"], expect_svc_perms, any_order=True)

        res_perms = SERVICE_TYPE_DICT[self.test_service_type].get_resource_permissions(self.test_resource_type)
        expect_res_perms = utils.TestSetup.get_PermissionNames(self, res_perms, combinations=True)
        path = "/resources/{}/permissions".format(res_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("permission_names", body)
        utils.check_val_type(body["permission_names"], list)
        utils.check_all_equal(body["permission_names"], expect_res_perms, any_order=True)

    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_SERVICES
    def test_GetResourceTypes_ServiceAccess(self):
        utils.warn_version(self, "validate allowed nested children resource types structure", "3.21.0", skip=True)

        utils.TestSetup.delete_TestService(self)
        body = utils.TestSetup.create_TestService(self, override_service_type=ServiceAccess.service_type)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        svc_id = info["resource_id"]

        path = "/services/{}".format(self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        svc = body["service"]
        utils.check_val_is_in("resource_child_allowed", svc)
        utils.check_val_is_in("resource_types_allowed", svc)
        utils.check_val_is_in("resource_structure_allowed", svc)
        utils.check_val_equal(svc["resource_child_allowed"], False)
        utils.check_val_equal(svc["resource_types_allowed"], [])
        utils.check_val_equal(svc["resource_structure_allowed"], {})

        path = "/resources/{}/types".format(svc_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resource_name", body)
        utils.check_val_is_in("resource_type", body)
        utils.check_val_is_in("children_resource_types", body)
        utils.check_val_is_in("children_resource_allowed", body)
        utils.check_val_is_in("root_service_id", body)
        utils.check_val_is_in("root_service_name", body)
        utils.check_val_is_in("root_service_type", body)
        utils.check_val_equal(body["resource_name"], self.test_service_name)
        utils.check_val_equal(body["resource_type"], "service")
        utils.check_val_equal(body["children_resource_types"], [])
        utils.check_val_equal(body["children_resource_allowed"], False)
        utils.check_val_equal(body["root_service_id"], svc_id)
        utils.check_val_equal(body["root_service_name"], self.test_service_name)
        utils.check_val_equal(body["root_service_type"], ServiceAccess.service_type)

    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_SERVICES
    def test_GetResourceTypes_ServiceJupyter(self):
        utils.warn_version(self, "service jupyter", "5.3.0", skip=True)

        utils.TestSetup.delete_TestService(self)
        body = utils.TestSetup.create_TestService(self, override_service_type=ServiceJupyter.service_type)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        svc_id = info["resource_id"]

        path = "/services/{}".format(self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        svc = body["service"]
        utils.check_val_is_in("resource_child_allowed", svc)
        utils.check_val_is_in("resource_types_allowed", svc)
        utils.check_val_is_in("resource_structure_allowed", svc)
        utils.check_val_equal(svc["resource_child_allowed"], True)
        utils.check_val_equal(svc["resource_types_allowed"], ["directory"])
        utils.check_val_equal(svc["resource_structure_allowed"], {"service": ["directory"]})

        path = "/resources/{}/types".format(svc_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resource_name", body)
        utils.check_val_is_in("resource_type", body)
        utils.check_val_is_in("children_resource_types", body)
        utils.check_val_is_in("children_resource_allowed", body)
        utils.check_val_is_in("root_service_id", body)
        utils.check_val_is_in("root_service_name", body)
        utils.check_val_is_in("root_service_type", body)
        utils.check_val_equal(body["resource_name"], self.test_service_name)
        utils.check_val_equal(body["resource_type"], "service")
        utils.check_val_equal(body["children_resource_types"], ["directory"])
        utils.check_val_equal(body["children_resource_allowed"], True)
        utils.check_val_equal(body["root_service_id"], svc_id)
        utils.check_val_equal(body["root_service_name"], self.test_service_name)
        utils.check_val_equal(body["root_service_type"], ServiceJupyter.service_type)

    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_SERVICES
    def test_GetResourceTypes_ServiceAPI(self):
        utils.warn_version(self, "validate allowed nested children resource types structure", "3.21.0", skip=True)

        utils.TestSetup.delete_TestService(self)
        body = utils.TestSetup.create_TestService(self)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        svc_id = info["resource_id"]
        res1_name = "test1"
        res2_name = "test2"
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=svc_id, override_resource_name=res1_name)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res1_id = info["resource_id"]
        body = utils.TestSetup.create_TestResource(self, parent_resource_id=res1_id, override_resource_name=res2_name)
        info = utils.TestSetup.get_ResourceInfo(self, override_body=body)
        res2_id = info["resource_id"]

        res_types_allowed = [Route.resource_type_name]
        struct_allowed = {
            "service": res_types_allowed,
            Route.resource_type_name: res_types_allowed
        }

        path = "/services/{}".format(self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        svc = body["service"]
        utils.check_val_is_in("resource_child_allowed", svc)
        utils.check_val_is_in("resource_types_allowed", svc)
        utils.check_val_is_in("resource_structure_allowed", svc)
        utils.check_val_equal(svc["resource_child_allowed"], True)
        utils.check_val_equal(svc["resource_types_allowed"], res_types_allowed)
        utils.check_val_equal(svc["resource_structure_allowed"], struct_allowed)

        path = "/resources/{}/types".format(svc_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resource_name", body)
        utils.check_val_is_in("resource_type", body)
        utils.check_val_is_in("children_resource_types", body)
        utils.check_val_is_in("children_resource_allowed", body)
        utils.check_val_is_in("root_service_id", body)
        utils.check_val_is_in("root_service_name", body)
        utils.check_val_is_in("root_service_type", body)
        utils.check_val_equal(body["resource_name"], self.test_service_name)
        utils.check_val_equal(body["resource_type"], "service")
        utils.check_val_equal(body["children_resource_types"], res_types_allowed)  # only routes under service
        utils.check_val_equal(body["children_resource_allowed"], True)
        utils.check_val_equal(body["root_service_id"], svc_id)
        utils.check_val_equal(body["root_service_name"], self.test_service_name)
        utils.check_val_equal(body["root_service_type"], self.test_service_type)

        path = "/resources/{}/types".format(res1_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resource_name", body)
        utils.check_val_is_in("resource_type", body)
        utils.check_val_is_in("children_resource_types", body)
        utils.check_val_is_in("children_resource_allowed", body)
        utils.check_val_is_in("root_service_id", body)
        utils.check_val_is_in("root_service_name", body)
        utils.check_val_is_in("root_service_type", body)
        utils.check_val_equal(body["resource_name"], res1_name)
        utils.check_val_equal(body["resource_type"], self.test_resource_type)
        utils.check_val_equal(body["children_resource_types"], res_types_allowed)  # routes nested any depth
        utils.check_val_equal(body["children_resource_allowed"], True)
        utils.check_val_equal(body["root_service_id"], svc_id)
        utils.check_val_equal(body["root_service_name"], self.test_service_name)
        utils.check_val_equal(body["root_service_type"], self.test_service_type)

        path = "/resources/{}/types".format(res2_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resource_name", body)
        utils.check_val_is_in("resource_type", body)
        utils.check_val_is_in("children_resource_types", body)
        utils.check_val_is_in("children_resource_allowed", body)
        utils.check_val_is_in("root_service_id", body)
        utils.check_val_is_in("root_service_name", body)
        utils.check_val_is_in("root_service_type", body)
        utils.check_val_equal(body["resource_name"], res2_name)
        utils.check_val_equal(body["resource_type"], self.test_resource_type)
        utils.check_val_equal(body["children_resource_types"], res_types_allowed)  # routes nested any depth
        utils.check_val_equal(body["children_resource_allowed"], True)
        utils.check_val_equal(body["root_service_id"], svc_id)
        utils.check_val_equal(body["root_service_name"], self.test_service_name)
        utils.check_val_equal(body["root_service_type"], self.test_service_type)

    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_SERVICES
    def test_GetResourceTypes_ServiceTHREDDS(self):
        utils.warn_version(self, "validate allowed nested children resource types structure", "3.21.0", skip=True)

        utils.TestSetup.delete_TestService(self)
        res_names = [
            "dir1",
            "dir2",
            "file1",
        ]
        dir1_name, dir2_name, file_name = res_names
        res_types = [
            Directory.resource_type_name,
            Directory.resource_type_name,
            File.resource_type_name,
        ]
        svc_id, dir1_id, dir2_id, file_id = utils.TestSetup.create_TestServiceResourceTree(
            self,
            override_service_type=ServiceTHREDDS.service_type,
            override_resource_names=res_names,
            override_resource_types=res_types
        )

        # nested file/dirs always allowed at any level expect under File
        res_types_allowed = [Directory.resource_type_name, File.resource_type_name]
        struct_allowed = {
            "service": res_types_allowed,
            Directory.resource_type_name: res_types_allowed,
            File.resource_type_name: [],
        }

        path = "/services/{}".format(self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        svc = body["service"]
        utils.check_val_is_in("resource_child_allowed", svc)
        utils.check_val_is_in("resource_types_allowed", svc)
        utils.check_val_is_in("resource_structure_allowed", svc)
        utils.check_val_equal(svc["resource_child_allowed"], True)
        utils.check_val_equal(svc["resource_types_allowed"], res_types_allowed)
        utils.check_val_equal(svc["resource_structure_allowed"], struct_allowed)

        path = "/resources/{}/types".format(svc_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resource_name", body)
        utils.check_val_is_in("resource_type", body)
        utils.check_val_is_in("children_resource_types", body)
        utils.check_val_is_in("children_resource_allowed", body)
        utils.check_val_is_in("root_service_id", body)
        utils.check_val_is_in("root_service_name", body)
        utils.check_val_is_in("root_service_type", body)
        utils.check_val_equal(body["resource_name"], self.test_service_name)
        utils.check_val_equal(body["resource_type"], "service")
        utils.check_val_equal(body["children_resource_types"], res_types_allowed)
        utils.check_val_equal(body["children_resource_allowed"], True)
        utils.check_val_equal(body["root_service_id"], svc_id)
        utils.check_val_equal(body["root_service_name"], self.test_service_name)
        utils.check_val_equal(body["root_service_type"], ServiceTHREDDS.service_type)

        path = "/resources/{}/types".format(dir1_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resource_name", body)
        utils.check_val_is_in("resource_type", body)
        utils.check_val_is_in("children_resource_types", body)
        utils.check_val_is_in("children_resource_allowed", body)
        utils.check_val_is_in("root_service_id", body)
        utils.check_val_is_in("root_service_name", body)
        utils.check_val_is_in("root_service_type", body)
        utils.check_val_equal(body["resource_name"], dir1_name)
        utils.check_val_equal(body["resource_type"], Directory.resource_type_name)
        utils.check_val_equal(body["children_resource_types"], res_types_allowed)
        utils.check_val_equal(body["children_resource_allowed"], True)
        utils.check_val_equal(body["root_service_id"], svc_id)
        utils.check_val_equal(body["root_service_name"], self.test_service_name)
        utils.check_val_equal(body["root_service_type"], ServiceTHREDDS.service_type)

        path = "/resources/{}/types".format(dir2_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resource_name", body)
        utils.check_val_is_in("resource_type", body)
        utils.check_val_is_in("children_resource_types", body)
        utils.check_val_is_in("children_resource_allowed", body)
        utils.check_val_is_in("root_service_id", body)
        utils.check_val_is_in("root_service_name", body)
        utils.check_val_is_in("root_service_type", body)
        utils.check_val_equal(body["resource_name"], dir2_name)
        utils.check_val_equal(body["resource_type"], Directory.resource_type_name)
        utils.check_val_equal(body["children_resource_types"], res_types_allowed)
        utils.check_val_equal(body["children_resource_allowed"], True)
        utils.check_val_equal(body["root_service_id"], svc_id)
        utils.check_val_equal(body["root_service_name"], self.test_service_name)
        utils.check_val_equal(body["root_service_type"], ServiceTHREDDS.service_type)

        path = "/resources/{}/types".format(file_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resource_name", body)
        utils.check_val_is_in("resource_type", body)
        utils.check_val_is_in("children_resource_types", body)
        utils.check_val_is_in("children_resource_allowed", body)
        utils.check_val_is_in("root_service_id", body)
        utils.check_val_is_in("root_service_name", body)
        utils.check_val_is_in("root_service_type", body)
        utils.check_val_equal(body["resource_name"], file_name)
        utils.check_val_equal(body["resource_type"], File.resource_type_name)
        utils.check_val_equal(body["children_resource_types"], [])
        utils.check_val_equal(body["children_resource_allowed"], False)
        utils.check_val_equal(body["root_service_id"], svc_id)
        utils.check_val_equal(body["root_service_name"], self.test_service_name)
        utils.check_val_equal(body["root_service_type"], ServiceTHREDDS.service_type)

    @runner.MAGPIE_TEST_RESOURCES
    @runner.MAGPIE_TEST_SERVICES
    def test_GetResourceTypes_ServiceGeoserver(self):
        utils.warn_version(self, "validate allowed nested children resource types structure", "3.21.0", skip=True)
        utils.warn_version(self, "multi-ows GeoServer service implementation", "3.21.0", skip=True)

        utils.TestSetup.delete_TestService(self)
        res_names = [
            "workspace1",
            "layer1",
        ]
        w1_name, l1_name = res_names
        res_types = [
            Workspace.resource_type_name,
            Layer.resource_type_name,
        ]
        svc_id, w1_id, l1_id = utils.TestSetup.create_TestServiceResourceTree(
            self,
            override_service_type=ServiceGeoserver.service_type,
            override_resource_names=res_names,
            override_resource_types=res_types
        )

        if TestVersion(self.version) >= TestVersion("3.35.0"):
            res_types_allowed = [
                Route.resource_type_name,
                Layer.resource_type_name,
                Process.resource_type_name,
                Workspace.resource_type_name,
            ]
            struct_allowed = {
                Service.resource_type_name: [Route.resource_type_name, Workspace.resource_type_name],
                Route.resource_type_name: [Route.resource_type_name, Workspace.resource_type_name],
                Workspace.resource_type_name: [Layer.resource_type_name, Process.resource_type_name],
                Layer.resource_type_name: [],
                Process.resource_type_name: [],
            }
        else:
            # nested file/dirs always allowed at any level expect under File
            res_types_allowed = [Layer.resource_type_name, Process.resource_type_name, Workspace.resource_type_name]
            struct_allowed = {
                Service.resource_type_name: [Workspace.resource_type_name],
                Workspace.resource_type_name: [Layer.resource_type_name, Process.resource_type_name],
                Layer.resource_type_name: [],
                Process.resource_type_name: [],
            }

        path = "/services/{}".format(self.test_service_name)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        svc = body["service"]  # type: JSON
        utils.check_val_is_in("resource_child_allowed", svc)
        utils.check_val_is_in("resource_types_allowed", svc)
        utils.check_val_is_in("resource_structure_allowed", svc)
        utils.check_val_equal(svc["resource_child_allowed"], True)
        utils.check_all_equal(svc["resource_types_allowed"], res_types_allowed, any_order=True)
        utils.check_val_equal(svc["resource_structure_allowed"], struct_allowed)

        path = "/resources/{}/types".format(svc_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resource_name", body)
        utils.check_val_is_in("resource_type", body)
        utils.check_val_is_in("children_resource_types", body)
        utils.check_val_is_in("children_resource_allowed", body)
        utils.check_val_is_in("root_service_id", body)
        utils.check_val_is_in("root_service_name", body)
        utils.check_val_is_in("root_service_type", body)
        utils.check_val_equal(body["resource_name"], self.test_service_name)
        utils.check_val_equal(body["resource_type"], "service")
        utils.check_val_equal(body["children_resource_types"], struct_allowed[Service.resource_type_name])
        utils.check_val_equal(body["children_resource_allowed"], True)
        utils.check_val_equal(body["root_service_id"], svc_id)
        utils.check_val_equal(body["root_service_name"], self.test_service_name)
        utils.check_val_equal(body["root_service_type"], ServiceGeoserver.service_type)

        path = "/resources/{}/types".format(w1_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resource_name", body)
        utils.check_val_is_in("resource_type", body)
        utils.check_val_is_in("children_resource_types", body)
        utils.check_val_is_in("children_resource_allowed", body)
        utils.check_val_is_in("root_service_id", body)
        utils.check_val_is_in("root_service_name", body)
        utils.check_val_is_in("root_service_type", body)
        utils.check_val_equal(body["resource_name"], w1_name)
        utils.check_val_equal(body["resource_type"], Workspace.resource_type_name)
        utils.check_val_equal(body["children_resource_types"], struct_allowed[Workspace.resource_type_name])
        utils.check_val_equal(body["children_resource_allowed"], True)
        utils.check_val_equal(body["root_service_id"], svc_id)
        utils.check_val_equal(body["root_service_name"], self.test_service_name)
        utils.check_val_equal(body["root_service_type"], ServiceGeoserver.service_type)

        path = "/resources/{}/types".format(l1_id)
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_is_in("resource_name", body)
        utils.check_val_is_in("resource_type", body)
        utils.check_val_is_in("children_resource_types", body)
        utils.check_val_is_in("children_resource_allowed", body)
        utils.check_val_is_in("root_service_id", body)
        utils.check_val_is_in("root_service_name", body)
        utils.check_val_is_in("root_service_type", body)
        utils.check_val_equal(body["resource_name"], l1_name)
        utils.check_val_equal(body["resource_type"], Layer.resource_type_name)
        utils.check_val_equal(body["children_resource_types"], [])
        utils.check_val_equal(body["children_resource_allowed"], False)
        utils.check_val_equal(body["root_service_id"], svc_id)
        utils.check_val_equal(body["root_service_name"], self.test_service_name)
        utils.check_val_equal(body["root_service_type"], ServiceGeoserver.service_type)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_DeleteNetworkTokens(self):
        """
        Test delete all network tokens.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete all network tokens", "5.0.0", skip=True)
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_name="test1")
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True, override_remote_user_name="test1",
                                                     override_node_name="test1")
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_name="test2")
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True, override_remote_user_name="test2",
                                                     override_node_name="test2")
        utils.TestSetup.create_TestNetworkToken(self, override_remote_user_name="test1", override_node_name="test1")
        utils.TestSetup.create_TestNetworkToken(self, override_remote_user_name="test2", override_node_name="test2")

        resp = utils.test_request(self, "DELETE", "/network/tokens", cookies=self.cookies, headers=self.headers)
        utils.check_response_basic_info(resp, 200, expected_method="DELETE")

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_DeleteNetworkTokens_NotRemoteUser(self):
        """
        Test deleting network tokens does not delete associated non-anonymous network users.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete all network tokens", "5.0.0", skip=True)
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_name="test1")
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True, override_remote_user_name="test1",
                                                     override_node_name="test1")
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_name="test2")
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True, override_remote_user_name="test2",
                                                     override_node_name="test2")
        utils.TestSetup.create_TestNetworkToken(self, override_remote_user_name="test1", override_node_name="test1")
        utils.TestSetup.create_TestNetworkToken(self, override_remote_user_name="test2", override_node_name="test2")

        utils.test_request(self, "DELETE", "/network/tokens", cookies=self.cookies, headers=self.headers)

        resp = utils.test_request(self, "GET", "/network/remote_users", cookies=self.cookies, headers=self.headers)
        json_body = utils.get_json_body(resp)
        utils.check_val_equal({u.get("remote_user_name") for u in json_body.get("remote_users", [{}])},
                              {"test1", "test2"})

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_DeleteNetworkTokens_AndAnonymousNetworkUsers(self):
        """
        Test deleting network tokens does delete associated anonymous network users.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete all network tokens", "5.0.0", skip=True)
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_name="test1")
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_name="test2")
        utils.TestSetup.create_TestNetworkToken(self, override_remote_user_name="test1", override_node_name="test1")
        utils.TestSetup.create_TestNetworkToken(self, override_remote_user_name="test2", override_node_name="test2")

        utils.test_request(self, "DELETE", "/network/tokens", cookies=self.cookies, headers=self.headers)

        resp = utils.test_request(self, "GET", "/network/remote_users", cookies=self.cookies, headers=self.headers)
        json_body = utils.get_json_body(resp)
        utils.check_val_false(bool(json_body["remote_users"]))

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetDecodeJWT(self):
        """
        Test decode a JSON web token.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Decode a JSON web token", "5.0.0", skip=True)

        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        claims = {"test": 123, "test2": "another value"}
        with utils.TestSetup.valid_jwt(self, override_jwt_claims=claims) as token:
            resp = utils.test_request(self, "GET", "/network/decode_jwt?token={}".format(token), cookies=self.cookies,
                                      headers=self.headers)
        utils.check_response_basic_info(resp)
        json_body = utils.get_json_body(resp)
        utils.check_val_true(bool(json_body.get("jwt_content")))
        utils.check_val_equal(json_body["jwt_content"].get("iss"), self.test_node_name)
        utils.check_val_equal(json_body["jwt_content"].get("aud"), get_constant("MAGPIE_NETWORK_INSTANCE_NAME"))
        for key, val in claims.items():
            utils.check_val_equal(json_body["jwt_content"].get(key), val)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetDecodeJWT_NoToken(self):
        """
        Test that decoding an empty JSON web token returns an error.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Decode a JSON web token", "5.0.0", skip=True)

        resp = utils.test_request(self, "GET", "/network/decode_jwt", cookies=self.cookies,
                                  headers=self.headers, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=400)
        json_body = utils.get_json_body(resp)
        utils.check_val_is_in("Missing token", json_body.get("detail", ""))

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetDecodeJWT_BadToken(self):
        """
        Test that decoding an improperly formatted JSON web token returns an error.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Decode a JSON web token", "5.0.0", skip=True)

        resp = utils.test_request(self, "GET", "/network/decode_jwt?token=abc123", cookies=self.cookies,
                                  headers=self.headers, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=400)
        json_body = utils.get_json_body(resp)
        utils.check_val_is_in("Token is improperly formatted", json_body.get("detail", ""))

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetDecodeJWT_BadIssuer(self):
        """
        Test that decoding a JSON web token with an issuer that doesn't exist as a node returns an error.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Decode a JSON web token", "5.0.0", skip=True)

        with utils.TestSetup.valid_jwt(self) as token:
            resp = utils.test_request(self, "GET", "/network/decode_jwt?token={}".format(token), cookies=self.cookies,
                                      headers=self.headers, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=400)
        json_body = utils.get_json_body(resp)
        utils.check_val_is_in("invalid or missing issuer claim", json_body.get("detail", ""))

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetDecodeJWT_Expired(self):
        """
        Test raise error when decoding a JSON web token that has expired.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Decode a JSON web token", "5.0.0", skip=True)

        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        expiry = datetime.datetime.utcnow() - datetime.timedelta(days=365)
        with utils.TestSetup.valid_jwt(self, override_jwt_expiry=expiry) as token:
            resp = utils.test_request(self, "GET", "/network/decode_jwt?token={}".format(token),
                                      cookies=self.cookies, headers=self.headers, expect_errors=True)
        json_info = utils.check_response_basic_info(resp, expected_code=400)
        utils.check_val_equal(json_info.get("call", {}).get("exception"), "ExpiredSignatureError")

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkNodes_AllInfo(self):
        """
        Test admin can view full information of all network nodes.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View network node information", "5.0.0", skip=True)

        expected_node_info = {
            "name": "test123",
            "base_url": "http://test1.example.com",
            "jwks_url": "http://test1.example.com/jwks",
            "token_url": "http://test1.example.com/token",
            "authorization_url": "http://test1.example.com/authorization",
            "redirect_uris": ["http://uri.test.some.example.com"]
        }
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_data=expected_node_info)
        resp = utils.test_request(self, "GET", "/network/nodes", cookies=self.cookies, headers=self.headers)

        utils.check_response_basic_info(resp)
        json_body = utils.get_json_body(resp)
        node_info = json_body.get("nodes", [{}])[0]
        utils.check_val_equal({k: v for k, v in node_info.items() if k in expected_node_info}, expected_node_info)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkNode_AllInfo(self):
        """
        Test admin can view full information of a network node.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View network node information", "5.0.0", skip=True)

        expected_node_info = {
            "name": "test123",
            "base_url": "http://test1.example.com",
            "jwks_url": "http://test1.example.com/jwks",
            "token_url": "http://test1.example.com/token",
            "authorization_url": "http://test1.example.com/authorization",
            "redirect_uris": ["http://uri.test.some.example.com"]
        }
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_data=expected_node_info)
        resp = utils.test_request(self, "GET", "/network/nodes/test123", cookies=self.cookies, headers=self.headers)

        utils.check_response_basic_info(resp)
        json_body = utils.get_json_body(resp)
        utils.check_val_equal({k: v for k, v in json_body.items() if k in expected_node_info}, expected_node_info)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkNode_NotFound(self):
        """
        Test non-existant node returns 404 error.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Can't find non-existant node", "5.0.0", skip=True)

        resp = utils.test_request(self, "GET", "/network/nodes/test123", cookies=self.cookies, headers=self.headers,
                                  expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=404)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkNode(self):
        """
        Test create a new network node.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Create a network node", "5.0.0", skip=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkNode_CreateAssociatedRecords(self):
        """
        Test create a new network node and check that the associated Group and anonymous User are created.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Create a network node", "5.0.0", skip=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)

        anonymous_name = "{}{}".format(get_constant("MAGPIE_NETWORK_NAME_PREFIX"), self.test_node_name)

        resp = utils.test_request(self, "GET", "/users/{}".format(anonymous_name), cookies=self.cookies,
                                  headers=self.headers, expect_errors=True)
        utils.check_response_basic_info(resp)

        resp = utils.test_request(self, "GET", "/groups/{}".format(anonymous_name), cookies=self.cookies,
                                  headers=self.headers, expect_errors=True)
        utils.check_response_basic_info(resp)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkNode_MissingParamName(self):
        """
        Test cannot create a new network node without required parameters.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Create a network node without required parameters", "5.0.0", skip=True)
        node_info = {
            "name": "test1",
            "base_url": "http://test1.example.com",
            "jwks_url": "http://test1.example.com/jwks",
            "token_url": "http://test1.example.com/token",
            "authorization_url": "http://test1.example.com/authorization",
            "redirect_uris": ["http://uri.test.some.example.com"]
        }

        for param in node_info:
            json_body = utils.TestSetup.create_TestNetworkNode(self, override_exist=True,
                                                               override_data={**node_info, param: None},
                                                               expect_errors=True)
            utils.check_val_equal(json_body.get("code"), 201 if param == "redirect_uris" else 400)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkNode_InvalidParam(self):
        """
        Test cannot create a new network node with invalid params.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Create a network node with invalid parameters", "5.0.0", skip=True)
        node_info = {
            "name": "test1",
            "base_url": "http://test1.example.com",
            "jwks_url": "http://test1.example.com/jwks",
            "token_url": "http://test1.example.com/token",
            "authorization_url": "http://test1.example.com/authorization",
            "redirect_uris": ["http://uri.test.some.example.com"]
        }

        for param in node_info:
            json_body = utils.TestSetup.create_TestNetworkNode(self, override_exist=True,
                                                               override_data={**node_info, param: ""},
                                                               expect_errors=True)
            utils.check_val_equal(json_body.get("code"), 400)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PatchNetworkNode(self):
        """
        Test can update attributes of a network node.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Update a network node", "5.0.0", skip=True)

        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        node_info = {
            "name": "test123",
            "base_url": "http://test1.example.com",
            "jwks_url": "http://test1.example.com/jwks",
            "token_url": "http://test1.example.com/token",
            "authorization_url": "http://test1.example.com/authorization",
            "redirect_uris": ["http://uri.test.some.example.com"]
        }
        resp = utils.test_request(self, "PATCH", "/network/nodes/{}".format(self.test_node_name), cookies=self.cookies,
                                  headers=self.headers, data=node_info)
        utils.check_response_basic_info(resp, expected_method="PATCH")
        self.extra_node_names.add("test123")  # indicate potential removal at a later point

        resp = utils.test_request(self, "GET", "/network/nodes/test123", cookies=self.cookies, headers=self.headers)
        json_body = utils.check_response_basic_info(resp)

        utils.check_val_equal({k: v for k, v in json_body.items() if k in node_info}, node_info)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PatchNetworkNode_CreateAssociatedRecords(self):
        """
        Test can update attributes of a network node.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Update a network node", "5.0.0", skip=True)

        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        resp = utils.test_request(self, "PATCH", "/network/nodes/{}".format(self.test_node_name), cookies=self.cookies,
                                  headers=self.headers, data={"name": "test123"})
        utils.check_response_basic_info(resp, expected_method="PATCH")
        self.extra_node_names.add("test123")  # indicate potential removal at a later point

        anonymous_name = "{}test123".format(get_constant("MAGPIE_NETWORK_NAME_PREFIX"))

        resp = utils.test_request(self, "GET", "/users/{}".format(anonymous_name), cookies=self.cookies,
                                  headers=self.headers, expect_errors=True)
        utils.check_response_basic_info(resp)

        resp = utils.test_request(self, "GET", "/groups/{}".format(anonymous_name), cookies=self.cookies,
                                  headers=self.headers, expect_errors=True)
        utils.check_response_basic_info(resp)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PatchNetworkNode_DuplicateName(self):
        """
        Test cannot update attributes of a network node if another node exists with the same name.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Update a network node", "5.0.0", skip=True)

        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_name="test123")
        node_info = {
            "name": "test123",
            "base_url": "http://test1.example.com",
            "jwks_url": "http://test1.example.com/jwks",
            "token_url": "http://test1.example.com/token",
            "authorization_url": "http://test1.example.com/authorization",
            "redirect_uris": ["http://uri.test.some.example.com"]
        }
        resp = utils.test_request(self, "PATCH", "/network/nodes/{}".format(self.test_node_name), cookies=self.cookies,
                                  headers=self.headers, data=node_info, expect_errors=True)
        utils.check_response_basic_info(resp, expected_method="PATCH", expected_code=409)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PatchNetworkNode_InvalidName(self):
        """
        Test cannot update attributes of a network node if the new name is invalid.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Update a network node", "5.0.0", skip=True)

        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        node_info = {
            "name": "test123",
            "base_url": "http://test1.example.com",
            "jwks_url": "http://test1.example.com/jwks",
            "token_url": "http://test1.example.com/token",
            "authorization_url": "http://test1.example.com/authorization",
            "redirect_uris": ["http://uri.test.some.example.com"]
        }

        for param in node_info:
            resp = utils.test_request(self, "PATCH", "/network/nodes/{}".format(self.test_node_name),
                                      cookies=self.cookies, headers=self.headers,
                                      data={**node_info, param: ""}, expect_errors=True)
            utils.check_response_basic_info(resp, expected_method="PATCH", expected_code=400)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_DeleteNetworkNode(self):
        """
        Test can delete a network node.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete a network node", "5.0.0", skip=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.delete_TestNetworkNode(self)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_DeleteNetworkNode_BadName(self):
        """
        Test cannot delete a network node if the node doesn't exist.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete a network node", "5.0.0", skip=True)
        resp = utils.TestSetup.delete_TestNetworkNode(self, allow_missing=True)
        utils.check_response_basic_info(resp, expected_method="DELETE", expected_code=404)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_DeleteNetworkNode_RemoveAssociatedRecords(self):
        """
        Test can delete a network node and the associated User and Group records are removed as well.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Delete a network node", "5.0.0", skip=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.delete_TestNetworkNode(self)

        anonymous_name = "{}{}".format(get_constant("MAGPIE_NETWORK_NAME_PREFIX"), self.test_node_name)

        resp = utils.test_request(self, "GET", "/users/{}".format(anonymous_name), cookies=self.cookies,
                                  headers=self.headers, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=404)

        resp = utils.test_request(self, "GET", "/groups/{}".format(anonymous_name), cookies=self.cookies,
                                  headers=self.headers, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=404)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkRemoteUsers(self):
        """
        Test get all remote user information.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Get remote user information", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)

        resp = utils.test_request(self, "GET", "/network/remote_users", cookies=self.cookies,
                                  headers=self.headers)
        json_body = utils.check_response_basic_info(resp)
        utils.check_val_equal(json_body.get("remote_users", [{}]), [{"user_name": self.test_user_name,
                                                                     "remote_user_name": self.test_remote_user_name,
                                                                     "node_name": self.test_node_name}])

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkRemoteUsers_OneUser(self):
        """
        Test get remote user information for a single user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Get remote user information", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True, override_user_name="test123",
                                        override_password=self.test_user_name, override_email="test123@example.com")
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True, override_remote_user_name="test123",
                                                     override_user_name="test123")

        resp = utils.test_request(self, "GET", "/network/remote_users?user_name={}".format(self.test_user_name),
                                  cookies=self.cookies, headers=self.headers)
        json_body = utils.check_response_basic_info(resp)
        utils.check_val_equal(json_body.get("remote_users", [{}]), [{"user_name": self.test_user_name,
                                                                     "remote_user_name": self.test_remote_user_name,
                                                                     "node_name": self.test_node_name}])

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_GetNetworkRemoteUser(self):
        """
        Test get remote user information for a single user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Get remote user information", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)

        resp = utils.test_request(self, "GET",
                                  "/network/nodes/{}/remote_users/{}".format(self.test_node_name,
                                                                             self.test_remote_user_name),
                                  cookies=self.cookies,
                                  headers=self.headers)
        json_body = utils.check_response_basic_info(resp)
        expected = {"user_name": self.test_user_name,
                    "remote_user_name": self.test_remote_user_name,
                    "node_name": self.test_node_name}
        actual = {k: v for k, v in json_body.items() if k in expected}
        utils.check_val_equal(actual, expected)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkRemoteUser(self):
        """
        Test create a remote user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Create a remote user", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkRemoteUser_MissingRequiredParams(self):
        """
        Test cannot create a remote user if required params are missing.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Create a remote user", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        data = {
            "remote_user_name": self.test_remote_user_name,
            "node_name": self.test_node_name
        }
        for key in data:
            resp = utils.test_request(self, "POST", "/network/remote_users", json={**data, key: None},
                                      expect_errors=True, headers=self.headers, cookies=self.cookies)
            utils.check_response_basic_info(resp, expected_method="POST", expected_code=400)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkRemoteUser_MissingNode(self):
        """
        Test cannot create a remote user when associated node is not found.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Create a remote user", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)

        data = {
            "remote_user_name": self.test_remote_user_name,
            "user_name": self.test_user_name,
            "node_name": self.test_node_name
        }
        resp = utils.test_request(self, "POST", "/network/remote_users", json=data,
                                  expect_errors=True, headers=self.headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, expected_method="POST", expected_code=404)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkRemoteUser_DuplicateRemoteUserName(self):
        """
        Test cannot create a remote user with the same name for the same node.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Create a remote user", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True, override_user_name="test123",
                                        override_password=self.test_user_name, override_email="test123@example.com")
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)

        data = {
            "remote_user_name": self.test_remote_user_name,
            "user_name": "test123",
            "node_name": self.test_node_name
        }
        resp = utils.test_request(self, "POST", "/network/remote_users", json=data,
                                  expect_errors=True, headers=self.headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, expected_method="POST", expected_code=500)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkRemoteUser_DuplicateUser(self):
        """
        Test cannot create a remote user with the same associated user for the same node.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Create a remote user", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)

        data = {
            "remote_user_name": "some_other_name",
            "user_name": self.test_user_name,
            "node_name": self.test_node_name
        }
        resp = utils.test_request(self, "POST", "/network/remote_users", json=data,
                                  expect_errors=True, headers=self.headers, cookies=self.cookies)
        utils.check_response_basic_info(resp, expected_method="POST", expected_code=500)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkRemoteUser_DifferentUserAndName(self):
        """
        Test create a remote user with a different name and associated user for the same node.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Create a remote user", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True, override_user_name="test123",
                                        override_password=self.test_user_name, override_email="test123@example.com")
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)

        data = {
            "remote_user_name": "test123",
            "user_name": "test123",
            "node_name": self.test_node_name
        }
        resp = utils.test_request(self, "POST", "/network/remote_users", json=data, headers=self.headers,
                                  cookies=self.cookies)
        utils.check_response_basic_info(resp, expected_code=201)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkRemoteUser_DifferentNodeSameName(self):
        """
        Test create a remote user with the same name and associated user for a different node.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Create a remote user", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_name="test123")
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True, override_node_name="test123")

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkRemoteUser_NoUser(self):
        """
        Test create a remote user with no user specified gets associated to the node's anonymous user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Create a remote user", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)

        data = {
            "remote_user_name": self.test_remote_user_name,
            "node_name": self.test_node_name
        }
        resp = utils.test_request(self, "POST", "/network/remote_users", json=data, headers=self.headers,
                                  cookies=self.cookies, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=201, expected_method="POST")

        self.extra_remote_user_names.add((self.test_remote_user_name, self.test_node_name))

        resp = utils.test_request(self, "GET",
                                  "/network/nodes/{}/remote_users/{}".format(self.test_node_name,
                                                                             self.test_remote_user_name),
                                  cookies=self.cookies,
                                  headers=self.headers)
        json_body = utils.check_response_basic_info(resp)
        data["user_name"] = "{}{}".format(get_constant("MAGPIE_NETWORK_NAME_PREFIX"), self.test_node_name)
        actual = {k: v for k, v in json_body.items() if k in data}
        utils.check_val_equal(actual, data)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PostNetworkRemoteUser_MultipleAnonymous(self):
        """
        Test create a remote user with no user specified gets associated to the node's anonymous user even when another
        remote user is associated with the anonymous user for that node.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Create a remote user", "5.0.0", skip=True)

        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True,
                                                     override_data={
                                                         "remote_user_name": self.test_remote_user_name,
                                                         "node_name": self.test_node_name
                                                     })

        data = {
            "remote_user_name": "other_remote_user_name",
            "node_name": self.test_node_name
        }
        resp = utils.test_request(self, "POST", "/network/remote_users", json=data, headers=self.headers,
                                  cookies=self.cookies, expect_errors=True)
        utils.check_response_basic_info(resp, expected_code=201, expected_method="POST")

        self.extra_remote_user_names.add((self.test_remote_user_name, self.test_node_name))

        resp = utils.test_request(self, "GET",
                                  "/network/nodes/{}/remote_users/{}".format(self.test_node_name,
                                                                             "other_remote_user_name"),
                                  cookies=self.cookies,
                                  headers=self.headers)
        json_body = utils.check_response_basic_info(resp)
        actual = {k: v for k, v in json_body.items() if k in data}
        utils.check_val_equal(actual, data)
        anonymous_username = "{}{}".format(get_constant("MAGPIE_NETWORK_NAME_PREFIX"), self.test_node_name)
        utils.check_val_equal(json_body["user_name"], anonymous_username)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PatchNetworkRemoteUser(self):
        """
        Test update a remote user.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Update a remote user", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True, override_user_name="test123_user_name",
                                        override_password=self.test_user_name, override_email="test123@example.com")
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True, override_name="test123_node_name")
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)

        data = {
            "remote_user_name": "test123",
            "user_name": "test123_user_name",
            "node_name": "test123_node_name"
        }

        resp = utils.test_request(self, "PATCH",
                                  "/network/nodes/{}/remote_users/{}".format(self.test_node_name,
                                                                             self.test_remote_user_name),
                                  json=data,
                                  headers=self.headers,
                                  cookies=self.cookies)
        utils.check_response_basic_info(resp, expected_code=200)
        self.extra_remote_user_names.add(("test123_user_name", "test123_node_name"))

        resp = utils.test_request(self, "GET",
                                  "/network/nodes/test123_node_name/remote_users/test123",
                                  cookies=self.cookies,
                                  headers=self.headers)
        json_body = utils.check_response_basic_info(resp)
        actual = {k: v for k, v in json_body.items() if k in data}
        utils.check_val_equal(actual, data)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_PatchNetworkRemoteUser_AssignAnonymous(self):
        """
        Test update a remote user so that it is assigned with the anonymous user for the same node.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "Update a remote user", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)

        resp = utils.test_request(self, "PATCH",
                                  "/network/nodes/{}/remote_users/{}".format(self.test_node_name,
                                                                             self.test_remote_user_name),
                                  json={"assign_anonymous": True},
                                  headers=self.headers,
                                  cookies=self.cookies)
        utils.check_response_basic_info(resp, expected_code=200)

        resp = utils.test_request(self, "GET",
                                  "/network/nodes/{}/remote_users/{}".format(self.test_node_name,
                                                                             self.test_remote_user_name),
                                  cookies=self.cookies,
                                  headers=self.headers)
        json_body = utils.check_response_basic_info(resp)
        anonymous_username = "{}{}".format(get_constant("MAGPIE_NETWORK_NAME_PREFIX"), self.test_node_name)
        utils.check_val_equal(json_body.get("user_name"), anonymous_username)


@runner.MAGPIE_TEST_UI
@six.add_metaclass(ABCMeta)
class Interface_MagpieUI_NoAuth(NoAuthTestCase, BaseTestCase):
    # pylint: disable=C0103,invalid-name
    """
    Interface class for unittests of Magpie UI. Test any operation that do not require user AuthN/AuthZ.

    Derived classes must implement :meth:`setUpClass` accordingly to generate the Magpie test application.
    """

    @classmethod
    def setUpClass(cls):
        raise NotImplementedError

    @runner.MAGPIE_TEST_STATUS
    def test_Home(self):
        utils.TestSetup.check_UpStatus(self, method="GET", path="/", expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_Swagger(self):
        utils.TestSetup.check_UpStatus(self, method="GET", path="/api", expected_type=CONTENT_TYPE_HTML,
                                       expected_title=None)  # explicitly ignore title value check

    @runner.MAGPIE_TEST_STATUS
    def test_Login(self):
        utils.TestSetup.check_UpStatus(self, method="GET", path="/ui/login", expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_ViewUsers(self):
        path = "/ui/users"
        utils.TestSetup.check_Unauthorized(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_ViewGroups(self):
        path = "/ui/groups"
        utils.TestSetup.check_Unauthorized(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_ViewServices(self):
        path = "/ui/services/default"
        utils.TestSetup.check_Unauthorized(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_ViewServicesOfType(self):
        path = "/ui/services/{}".format(self.test_service_type)
        utils.TestSetup.check_Unauthorized(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_EditUser(self):
        path = "/ui/users/{}/default".format(self.test_user_name)
        utils.TestSetup.check_Unauthorized(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_EditGroup(self):
        path = "/ui/groups/{}/default".format(self.test_group_name)
        utils.TestSetup.check_Unauthorized(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_EditService(self):
        path = "/ui/services/{type}/{name}".format(type=self.test_service_type, name=self.test_service_name)
        utils.TestSetup.check_Unauthorized(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_AddUser(self):
        path = "/ui/users/add"
        utils.TestSetup.check_Unauthorized(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)
        utils.TestSetup.check_Unauthorized(self, method="POST", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_AddGroup(self):
        path = "/ui/groups/add"
        utils.TestSetup.check_Unauthorized(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)
        utils.TestSetup.check_Unauthorized(self, method="POST", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_AddService(self):
        path = "/ui/services/{}/add".format(self.test_service_type)
        utils.TestSetup.check_Unauthorized(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)
        utils.TestSetup.check_Unauthorized(self, method="POST", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_ViewUserAccount(self):
        path = "/ui/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))
        utils.TestSetup.check_Unauthorized(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)
        utils.TestSetup.check_Unauthorized(self, method="POST", path=path, expected_type=CONTENT_TYPE_HTML)


@runner.MAGPIE_TEST_UI
@six.add_metaclass(ABCMeta)
class Interface_MagpieUI_UsersAuth(UserTestCase, BaseTestCase):
    # pylint: disable=C0103,invalid-name
    """
    Interface class for unittests of Magpie UI. Test any operation that require at least logged user AuthN/AuthZ.

    Derived classes must implement :meth:`setUpClass` accordingly to generate the Magpie test application.

    .. warning::
        After base setup completes, the remembered cookies are admin-level to allow setup of more specific test items
        per test case. It is necessary to call :meth:`login_test_user` after all setup data is completed in order to
        actually evaluate non-admin-level operations.

    .. seealso::
        - :meth:`UserTestCase.setUp`
        - :meth:`UserTestCase.login_test_user`
    """

    def __init__(self, *args, **kwargs):
        super(Interface_MagpieUI_UsersAuth, self).__init__(*args, **kwargs)
        self.magpie_title = "Magpie User Management"

    @classmethod
    def setUpClass(cls):
        raise NotImplementedError

    @runner.MAGPIE_TEST_LOGIN
    def test_FormLogin(self):
        utils.check_or_try_logout_user(self)
        resp = utils.test_request(self, "GET", "/session", headers=self.test_headers, cookies=self.test_cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_equal(body["authenticated"], False)

        header, cookies = utils.check_or_try_login_user(self, use_ui_form_submit=True,
                                                        username=self.test_user_name, password=self.test_user_name)
        resp = utils.test_request(self, "GET", "/session", headers=header, cookies=cookies)
        body = utils.check_response_basic_info(resp)
        utils.check_val_equal(body["authenticated"], True)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_equal(info["user_name"], self.test_user_name)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    def test_UserAccount_ViewDetails(self):
        """
        Logged user can view its own details on account page.
        """
        utils.warn_version(self, "user account page", "2.0.0", skip=True)
        self.login_test_user()
        path = "/ui/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))
        resp = utils.TestSetup.check_UpStatus(self, method="GET", path=path)
        utils.check_val_is_in("Account User", resp.text)
        utils.check_val_is_in(self.test_user_name, resp.text)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    def test_UserAccount_ViewDiscoverableGroupsMembership(self):
        """
        Logged user can view discoverable groups and which ones he has membership on.
        """
        utils.warn_version(self, "user account page", "2.0.0", skip=True)
        self.login_test_user()
        path = "/ui/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))
        resp = utils.TestSetup.check_UpStatus(self, method="GET", path=path)
        utils.check_val_is_in("Account User", resp.text)
        utils.check_val_is_in(self.test_user_name, resp.text)

    @runner.MAGPIE_TEST_STATUS
    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_USERS
    def test_UserAccount_DisplayedStatus(self):
        utils.warn_version(self, "user status displayed in UI user account page", "3.9.0", skip=True)

        test_user = "test-{}".format(uuid.uuid4())
        utils.TestSetup.create_TestUser(self, override_user_name=test_user)

        self.login_test_user(override_user_name=test_user)
        path = "/ui/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))
        resp = utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)
        html_search = [
            {"class": ["content"]}, {"class": ["panel-box"]}, {"class": ["panel-body"]},        # main user info box
            {"class": ["panel-box"]}, {"class": ["panel-fields"]}, {"class": ["panel-line"]},   # sub 'details' box
            {"name": "tr", "index": 3}, {"name": "td", "index": 1}, {"class": ["status-container"]}   # user status
        ]
        user_status = utils.find_html_body_contents(resp, html_search)
        utils.check_val_is_in("OK", str(user_status))

        webhook_update_error_status(test_user)  # change to bad status to test other case
        resp = utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)
        user_status = utils.find_html_body_contents(resp, html_search)
        utils.check_val_not_in("OK", str(user_status))
        utils.check_val_is_in("USER_STATUS_ERROR", str(user_status))

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_FUNCTIONAL
    def test_UserAccount_UpdateDetails_email(self):
        """
        Logged user can update its own email on account page.
        """
        utils.warn_version(self, "user account page", "2.0.0", skip=True)
        self.login_test_user()
        data = {"new_user_email": "new-mail@unittest-mail.com"}
        path = "/ui/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))
        resp = utils.TestSetup.check_FormSubmit(self, form_match="edit_email", form_submit="edit_email",
                                                method="GET", path=path)
        resp = utils.TestSetup.check_FormSubmit(self, form_match="edit_email", form_submit="save_email",
                                                form_data=data, previous_response=resp)
        utils.check_ui_response_basic_info(resp, expected_title="Magpie User Management")
        path = "/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))
        resp = utils.test_request(self, "GET", path, headers=self.json_headers, cookies=self.test_cookies)
        body = utils.check_response_basic_info(resp)
        info = utils.TestSetup.get_UserInfo(self, override_body=body)
        utils.check_val_equal(info["email"], data["new_user_email"])

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_FUNCTIONAL
    def test_UserAccount_UpdateDetails_password(self):
        """
        Logged user can update its own password on account page.
        """
        utils.warn_version(self, "user account page", "2.0.0", skip=True)
        self.login_test_user()
        data = {"new_user_password": "12345678987654321"}
        # trigger the edit button form to obtain the 1st response with input field, then submit 2nd form with new value
        path = "/ui/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))
        resp = utils.TestSetup.check_FormSubmit(self, form_match="edit_password", form_submit="edit_password",
                                                method="GET", path=path)
        resp = utils.TestSetup.check_FormSubmit(self, form_match="edit_password", form_submit="save_password",
                                                form_data=data, previous_response=resp)
        utils.check_ui_response_basic_info(resp, expected_title="Magpie User Management")
        # cannot check modified password value directly (because regenerated hash), therefore validate login with it
        utils.check_or_try_logout_user(self)
        resp = utils.test_request(self, "POST", "/signin", headers=self.json_headers, cookies={},
                                  data={"user_name": self.test_user_name, "password": data["new_user_password"]})
        utils.check_response_basic_info(resp, 200, expected_method="POST")
        # verify that old password does not work anymore
        utils.check_or_try_logout_user(self)
        resp = utils.test_request(self, "POST", "/signin", headers=self.json_headers, cookies={}, expect_errors=True,
                                  data={"user_name": self.test_user_name, "password": self.test_user_name})
        utils.check_response_basic_info(resp, 401, expected_method="POST")

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_FUNCTIONAL
    def test_UserAccount_DeleteSelf(self):
        """
        Logged user can delete his own account on account page.
        """
        utils.warn_version(self, "delete account on user account page", "3.5.0", skip=True)

        other_user = self.test_user_name + "-other"
        utils.TestSetup.delete_TestUser(self, override_user_name=other_user)
        utils.TestSetup.create_TestUser(self, override_user_name=other_user)
        utils.check_or_try_logout_user(self)

        _, cookies = utils.check_or_try_login_user(self, username=other_user, password=other_user)

        # trigger the Delete Account button form to obtain the 1st response, then trigger the confirmation Delete button
        path = "/ui/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))
        resp = utils.TestSetup.check_FormSubmit(self, form_match="delete_user", form_submit="delete",
                                                method="GET", path=path, override_cookies=cookies)
        utils.check_ui_response_basic_info(resp, expected_title="Magpie Administration")

        # verify if user cannot log back in
        data = {"user_name": other_user, "password": other_user}
        resp = utils.test_request(self, "POST", "/signin", json=data, expect_errors=True,
                                  headers=self.json_headers, cookies={})
        utils.check_response_basic_info(resp, 401, expected_method="POST")

        self.login_admin()
        utils.TestSetup.check_NonExistingTestUser(self, override_user_name=other_user)

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_UserAccount_NetworkInfo_WithRemoteUser(self):
        """
        Test that remote user information is visible in a table

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View network info.", "5.0.0", skip=True)

        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)

        self.login_test_user()
        path = "/ui/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))
        resp = utils.TestSetup.check_UpStatus(self, method="GET", path=path)

        nodes_table = utils.find_html_body_contents(resp, [{"class": ["content"]}, {"id": "network_node_list"}])
        utils.check_val_true(bool(nodes_table))

        node_info = nodes_table.find_all("tr", recursive=True)[-1].find_all("td")
        utils.check_val_equal(node_info[0].text, self.test_node_name)
        utils.check_val_equal(node_info[1].text, self.test_remote_user_name)
        utils.check_val_equal(node_info[2].find("input").attrs.get("name"),
                              "delete_node_link_{}".format(self.test_node_name))

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_UserAccount_NetworkInfo_WithoutRemoteUser(self):
        """
        Test that node information is visible in a table even if there is no remote user for that node

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View network info.", "5.0.0", skip=True)

        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)

        self.login_test_user()
        path = "/ui/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))
        resp = utils.TestSetup.check_UpStatus(self, method="GET", path=path)

        nodes_table = utils.find_html_body_contents(resp, [{"class": ["content"]}, {"id": "network_node_list"}])
        utils.check_val_true(bool(nodes_table))

        node_info = nodes_table.find_all("tr", recursive=True)[-1].find_all("td")
        utils.check_val_equal(node_info[0].text, self.test_node_name)
        utils.check_val_equal(node_info[1].text.strip(), "")
        utils.check_val_equal(node_info[2].find("input").attrs.get("name"),
                              "create_node_link_{}".format(self.test_node_name))

    @runner.MAGPIE_TEST_USERS
    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode(enable=False)
    def test_UserAccount_NetworkInfo_NetworkModeOff(self):
        """
        Test that node information is not visible when network mode is off.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View network info.", "5.0.0", skip=True)

        self.login_test_user()
        path = "/ui/users/{}".format(get_constant("MAGPIE_LOGGED_USER"))
        resp = utils.TestSetup.check_UpStatus(self, method="GET", path=path)

        nodes_table = utils.find_html_body_contents(resp, [{"class": ["content"]}, {"id": "network_node_list"}])
        utils.check_val_false(bool(nodes_table))

    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_UserNetworkAuthorization(self):
        """
        Test that authorization view is shown if there is a valid token in the request.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View authorization page.", "5.0.0", skip=True)

        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)

        with utils.TestSetup.valid_jwt(self, override_jwt_claims={"user_name": "test123"}) as token:
            self.login_test_user()
            path = "/ui/network/authorize?token={}&response_type=id_token&redirect_uri={}".format(
                token, json.loads(self.test_redirect_uris)[0]
            )
            resp = utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_title="Magpie")
        node_form = utils.find_html_body_contents(resp, [{"class": ["content"]}, {"id": "authorize_node_link"}])
        utils.check_val_true(bool(node_form))
        utils.check_val_is_in(
            "Magpie is requesting permission to link your account with the test123 user's account",
            node_form.text
        )
        utils.check_val_is_in(
            'on the Magpie instance named "{}"'.format(self.test_node_name),  # pylint: disable=C4001
            node_form.text
        )
        token_input = node_form.find_all("input", recursive=True)[0]
        token = token_input.attrs.get("value")
        utils.check_val_true(bool(token))
        claims = jwt.decode(token, options={"verify_signature": False})
        expected = {
            "requesting_user_name": "test123",
            "user_name": self.test_user_name,
            "iss": get_constant("MAGPIE_NETWORK_INSTANCE_NAME"),
            "aud": self.test_node_name
        }
        expiry = claims.pop("exp")
        utils.check_val_type(expiry, int)
        utils.check_val_equal(expected, claims)

    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_UserNetworkAuthorization_BadResponseType(self):
        """
        Test that authorization view is not shown if the response type is invalid.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View authorization page.", "5.0.0", skip=True)

        with utils.TestSetup.valid_jwt(self, override_jwt_claims={"user_name": "test123"}) as token:
            headers, cookies = self.login_test_user()
            path = "/ui/network/authorize?token={}&response_type=other&redirect_uri={}".format(
                token, json.loads(self.test_redirect_uris)[0]
            )
            resp = utils.test_request(self, "GET", path, headers=headers, cookies=cookies, expect_errors=True)
            utils.check_val_equal(resp.status_code, 400)

    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_UserNetworkAuthorization_NoToken(self):
        """
        Test that authorization view is not shown if the token is missing.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View authorization page.", "5.0.0", skip=True)

        headers, cookies = self.login_test_user()
        path = "/ui/network/authorize?response_type=id_token&redirect_uri={}".format(
            json.loads(self.test_redirect_uris)[0])
        resp = utils.test_request(self, "GET", path, headers=headers, cookies=cookies, expect_errors=True)
        utils.check_val_equal(resp.status_code, 400)

    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_UserNetworkAuthorization_InvalidToken(self):
        """
        Test that authorization view is not shown if the token is missing.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View authorization page.", "5.0.0", skip=True)

        headers, cookies = self.login_test_user()
        path = "/ui/network/authorize?token=123123&response_type=id_token&redirect_uri={}".format(
            json.loads(self.test_redirect_uris)[0])
        resp = utils.test_request(self, "GET", path, headers=headers, cookies=cookies, expect_errors=True)
        utils.check_val_equal(resp.status_code, 400)

    @runner.MAGPIE_TEST_LOGGED
    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_UserNetworkAuthorization_BadRedirectURI(self):
        """
        Test that authorization view is not shown if the response type is invalid.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View authorization page.", "5.0.0", skip=True)

        with utils.TestSetup.valid_jwt(self, override_jwt_claims={"user_name": "test123"}) as token:
            headers, cookies = self.login_test_user()
            path = "/ui/network/authorize?token={}&response_type=id_token&redirect_uri=blah".format(token)
            resp = utils.test_request(self, "GET", path, headers=headers, cookies=cookies, expect_errors=True)
            utils.check_val_equal(resp.status_code, 400)


@runner.MAGPIE_TEST_UI
@six.add_metaclass(ABCMeta)
class Interface_MagpieUI_AdminAuth(AdminTestCase, BaseTestCase):
    # pylint: disable=C0103,invalid-name
    """
    Interface class for unittests of Magpie UI. Test any operation that require at least 'administrator' group
    AuthN/AuthZ.

    Derived classes must implement :meth:`setUpClass` accordingly to generate the Magpie test application.
    """

    @classmethod
    def setUpClass(cls):
        raise NotImplementedError

    @runner.MAGPIE_TEST_STATUS
    def test_Home_PageStatus(self):
        utils.TestSetup.check_UpStatus(self, method="GET", path="/")

    @runner.MAGPIE_TEST_STATUS
    def test_Login_PageStatus(self):
        utils.TestSetup.check_UpStatus(self, method="GET", path="/ui/login")

    @runner.MAGPIE_TEST_STATUS
    def test_ViewUsers_PageStatus(self):
        utils.TestSetup.check_UpStatus(self, method="GET", path="/ui/users")

    @runner.MAGPIE_TEST_STATUS
    def test_ViewUsers_Goto_EditUser_PageStatus(self):
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        form = {"edit": None, "user_name": self.test_user_name}
        resp = utils.TestSetup.check_FormSubmit(self, form_match=form, form_submit="edit", path="/ui/users")
        if TestVersion(self.version) < "2":
            test = "Edit User: {}".format(self.test_user_name)
        else:
            test = "Edit User: [{}]".format(self.test_user_name)
        utils.check_val_is_in(test, resp.text, msg=utils.null)

    @runner.MAGPIE_TEST_STATUS
    def test_ViewGroups_PageStatus(self):
        utils.TestSetup.check_UpStatus(self, method="GET", path="/ui/groups")

    @runner.MAGPIE_TEST_STATUS
    def test_ViewGroups_Goto_EditGroup_PageStatus(self):
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.delete_TestUser(self)
        form = {"edit": None, "group_name": self.test_group_name}
        resp = utils.TestSetup.check_FormSubmit(self, form_match=form, form_submit="edit", path="/ui/groups")
        if TestVersion(self.version) < "2":
            test = "Edit Group: {}".format(self.test_group_name)
        else:
            test = "Edit Group: [{}]".format(self.test_group_name)
        utils.check_val_is_in(test, resp.text, msg=utils.null)

    @runner.MAGPIE_TEST_STATUS
    def test_ViewServicesDefault_PageStatus(self):
        utils.TestSetup.check_UpStatus(self, method="GET", path="/ui/services/default")

    @runner.MAGPIE_TEST_STATUS
    def test_ViewServicesOfType_PageStatus(self):
        path = "/ui/services/{}".format(self.test_service_type)
        utils.TestSetup.check_UpStatus(self, method="GET", path=path)

    @runner.MAGPIE_TEST_STATUS
    def test_ViewServices_Goto_EditService_PageStatus(self):
        utils.TestSetup.create_TestService(self)
        form = {"edit": None, "service_name": self.test_service_name}
        path = "/ui/services/{}".format(self.test_service_type)
        resp = utils.TestSetup.check_FormSubmit(self, form_match=form, form_submit="edit", path=path)
        find = "<span class=\"panel-value\">{}</span>".format(self.test_service_name)
        utils.check_val_is_in(find, resp.text, msg=utils.null)

    @runner.MAGPIE_TEST_STATUS
    def test_EditUser_PageStatus(self):
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        path = "/ui/users/{}/default".format(self.test_user_name)
        utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_EditUser_NetworkInfo_WithRemoteUser(self):
        """
        Test that remote user information is visible in a table

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View network info.", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        utils.TestSetup.create_TestNetworkRemoteUser(self, override_exist=True)
        path = "/ui/users/{}/default".format(self.test_user_name)
        resp = utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

        nodes_table = utils.find_html_body_contents(resp, [{"class": ["content"]}, {"id": "network_node_list"}])
        utils.check_val_true(bool(nodes_table))

        node_info = nodes_table.find_all("tr", recursive=True)[-1].find_all("td")
        utils.check_val_equal(node_info[0].text, self.test_node_name)
        utils.check_val_equal(node_info[1].text, self.test_remote_user_name)
        utils.check_val_equal(node_info[2].find("input").attrs.get("name"),
                              "delete_node_link_{}".format(self.test_node_name))

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode
    def test_EditUser_NetworkInfo_WithoutRemoteUser(self):
        """
        Test that remote user information is not visible when there are no remote users for the given user
        but that the table is still visible.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View network info.", "5.0.0", skip=True)

        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        utils.TestSetup.create_TestNetworkNode(self, override_exist=True)
        path = "/ui/users/{}/default".format(self.test_user_name)
        resp = utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

        nodes_table = utils.find_html_body_contents(resp, [{"class": ["content"]}, {"id": "network_node_list"}])
        utils.check_val_true(bool(nodes_table))
        utils.check_val_equal(len(nodes_table.find_all("tr", recursive=True)), 1)  # header row only

    @runner.MAGPIE_TEST_NETWORK
    @utils.check_network_mode(enable=False)
    def test_EditUser_NetworkInfo_NetworkModeOff(self):
        """
        Test that remote user information and table is not visible when network mode is off.

        .. versionadded:: 5.0
        """
        utils.warn_version(self, "View network info.", "5.0.0", skip=True)
        utils.TestSetup.create_TestGroup(self, override_exist=True)
        utils.TestSetup.create_TestUser(self, override_exist=True)
        path = "/ui/users/{}/default".format(self.test_user_name)
        resp = utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

        nodes_table = utils.find_html_body_contents(resp, [{"class": ["content"]}, {"id": "network_node_list"}])
        utils.check_val_false(bool(nodes_table))

    @runner.MAGPIE_TEST_USERS
    def test_EditUser_DisplayedInheritedPermissionPriority(self):
        """
        Evaluate displayed permission when inherited option is selected to make sure highest priority are shown.

        .. seealso::
            - Issue `#463 <https://github.com/Ouranosinc/Magpie/issues/463>`_
        """
        # setup test data
        svc_id, res1_id, res2_id = utils.TestSetup.create_TestServiceResourceTree(
            self, override_resource_names=["res1", "res2"], resource_depth=2
        )
        res3_info = utils.TestSetup.create_TestResource(self, parent_resource_id=res1_id, override_resource_name="res3")
        res3_id = res3_info["resource"]["resource_id"]
        res4_info = utils.TestSetup.create_TestResource(self, parent_resource_id=res1_id, override_resource_name="res4")
        res4_id = res4_info["resource"]["resource_id"]
        res5_info = utils.TestSetup.create_TestResource(self, parent_resource_id=res1_id, override_resource_name="res5")
        res5_id = res5_info["resource"]["resource_id"]
        anonymous = get_constant("MAGPIE_ANONYMOUS_GROUP")
        grp1_info = utils.TestSetup.create_TestGroup(self, self.test_group_name + "-1", override_exist=True)
        grp2_info = utils.TestSetup.create_TestGroup(self, self.test_group_name + "-2", override_exist=True)
        grp1_name = grp1_info["group"]["group_name"]
        grp2_name = grp2_info["group"]["group_name"]
        usr_info = utils.TestSetup.create_TestUser(self, override_group_name=anonymous)
        usr_name = usr_info["user"]["user_name"]
        utils.TestSetup.assign_TestUserGroup(self, override_user_name=usr_name, override_group_name=grp1_name)
        utils.TestSetup.assign_TestUserGroup(self, override_user_name=usr_name, override_group_name=grp2_name)

        # setup test permissions
        #                 | User  | Group1 | Group2 | Anonymous | Inherited Priority [from] <priority reason>
        # ----------------+-------+--------+--------+-----------+------------------------------------------------------
        #   [svc]         |       |        | r-A-R  | r-D-R     | r-A-R [Group2] any group > anonymous (even if deny)
        #      [res1]     | r-A-R | r-D-R  |        | r-A-R     | r-A-R [User]   user > any group (even if deny)
        #         [res2]  |       | r-D-R  | r-A-R  |           | r-D-R [Group2] deny > allow for equal priority groups
        #         [res3]  | r-D-M |        |        | r-A-R     | r-D-M [User]   user > any group (match not important)
        #         [res4]  |       |        |        | r-A-R     | r-A-R [Anonym] only available one
        #         [res5]  | r-A-R |        |        | r-D-M     | r-A-R [User] user > any group (even if deny / match)
        perm = Permission.READ
        rAR = PermissionSet(perm, Access.ALLOW, Scope.RECURSIVE)  # noqa
        rDR = PermissionSet(perm, Access.DENY, Scope.RECURSIVE)   # noqa
        rDM = PermissionSet(perm, Access.DENY, Scope.MATCH)       # noqa
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp2_name, override_resource_id=svc_id, override_permission=rAR)
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=anonymous, override_resource_id=svc_id, override_permission=rDR)
        utils.TestSetup.create_TestUserResourcePermission(
            self, override_user_name=usr_name, override_resource_id=res1_id, override_permission=rAR)
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp1_name, override_resource_id=res1_id, override_permission=rDR)
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=anonymous, override_resource_id=res1_id, override_permission=rAR)
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp1_name, override_resource_id=res2_id, override_permission=rDR)
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=grp2_name, override_resource_id=res2_id, override_permission=rAR)
        utils.TestSetup.create_TestUserResourcePermission(
            self, override_user_name=usr_name, override_resource_id=res3_id, override_permission=rDM)
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=anonymous, override_resource_id=res3_id, override_permission=rAR)
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=anonymous, override_resource_id=res4_id, override_permission=rAR)
        utils.TestSetup.create_TestUserResourcePermission(
            self, override_user_name=usr_name, override_resource_id=res5_id, override_permission=rAR)
        utils.TestSetup.create_TestGroupResourcePermission(
            self, override_group_name=anonymous, override_resource_id=res5_id, override_permission=rDM)

        # test with display option activated for inherited permissions
        path = "/ui/users/{}/{}".format(usr_name, self.test_service_type)
        data = {"inherit_groups_permissions": True}
        resp = utils.TestSetup.check_FormSubmit(self, form_match="toggle_visible_perms", form_data=data, path=path)
        # find displayed resources/permissions in hierarchy
        hierarchy = {svc_id: {res1_id: {res2_id: {}, res3_id: {}, res4_id: {}, res5_id: {}}}}
        res_perms = utils.find_html_resource_tree_permissions(resp, perm, hierarchy, version=self.version)

        utils.check_val_equal(res_perms[svc_id], rAR)
        utils.check_val_equal(res_perms[res1_id], rAR)
        utils.check_val_equal(res_perms[res2_id], rDR)
        utils.check_val_equal(res_perms[res3_id], rDM)
        utils.check_val_equal(res_perms[res4_id], rAR)
        utils.check_val_equal(res_perms[res5_id], rAR)

    @runner.MAGPIE_TEST_STATUS
    def test_EditUserService_PageStatus(self):
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self)
        utils.TestSetup.create_TestService(self)
        path = "/ui/users/{usr}/{type}".format(usr=self.test_user_name, type=self.test_service_type)
        utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_EditGroup_PageStatus(self):
        utils.TestSetup.create_TestGroup(self)
        path = "/ui/groups/{}/default".format(self.test_group_name)
        utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_EditGroupService_PageStatus(self):
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestService(self)
        path = "/ui/groups/{grp}/{type}".format(grp=self.test_group_name, type=self.test_service_type)
        utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_EditService_PageStatus(self):
        utils.TestSetup.create_TestService(self)
        path = "/ui/services/{type}/{name}".format(type=self.test_service_type, name=self.test_service_name)
        utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_AddUser_PageStatus(self):
        path = "/ui/users/add"
        utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)
        # empty fields, same page but with 'incorrect' indicator due to invalid form inputs
        utils.TestSetup.check_UpStatus(self, method="POST", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_USERS
    def test_AddUser_FormSubmit(self):
        """
        Check that form submission to create a user from UI works, and then redirects to user lists on success.
        """
        data = {"user_name": self.test_user_name, "group_name": get_constant("MAGPIE_USERS_GROUP"),
                "email": "{}@mail.com".format(self.test_user_name),
                "password": self.test_user_name, "confirm": self.test_user_name}
        path = "/ui/users/add"
        form = "add_user_form"
        resp = utils.TestSetup.check_FormSubmit(self, form_match=form, form_submit="create", form_data=data, path=path)
        body = utils.check_ui_response_basic_info(resp)

        # redirected response should be directly the list of users with the new one added
        utils.check_val_is_in("<h1>Users</h1>", body)
        utils.check_val_is_in("id=\"view_users_list\"", body)
        utils.check_val_is_in(self.test_user_name, body)

    @runner.MAGPIE_TEST_USERS
    def test_AddUser_FormSubmit_WithExtraUsernameRegex_Invalid(self):
        """
        Check that the extra_user_name_regex setting is used to validate a new user name when the user name is
        invalid according to that regex but is valid according to the ax.PARAM_REGEX.

        .. versionadded:: 3.37
        """
        utils.warn_version(self, "extra username regex added", "3.37", skip=True)
        with utils.mocked_get_settings(settings={"magpie.user_name_extra_regex": "^$"}):
            data = {"user_name": self.test_user_name, "group_name": get_constant("MAGPIE_USERS_GROUP"),
                    "email": "{}@mail.com".format(self.test_user_name),
                    "password": self.test_user_name, "confirm": self.test_user_name}
            path = "/ui/users/add"
            form = "add_user_form"
            resp = utils.TestSetup.check_FormSubmit(self, form_match=form, form_submit="create", form_data=data,
                                                    path=path)
            body = utils.check_ui_response_basic_info(resp)
            msg = s.Users_CheckInfo_UserNameValueExtraRegex_BadRequestResponseSchema.description
            utils.check_val_is_in(msg, html.unescape(body))

    @runner.MAGPIE_TEST_USERS
    def test_AddUser_FormSubmit_WithExtraUsernameRegex_ValidGoodUsername(self):
        """
        Check that the user_name_extra_regex setting is used to validate a new user name when the user name is
        valid according to that regex and the ax.PARAM_REGEX.

        .. versionadded:: 3.37
        """
        utils.warn_version(self, "extra username regex added", "3.37", skip=True)
        with utils.mocked_get_settings(settings={"magpie.user_name_extra_regex": "^.*$"}):
            data = {"user_name": self.test_user_name, "group_name": get_constant("MAGPIE_USERS_GROUP"),
                    "email": "{}@mail.com".format(self.test_user_name),
                    "password": self.test_user_name, "confirm": self.test_user_name}
            path = "/ui/users/add"
            form = "add_user_form"
            resp = utils.TestSetup.check_FormSubmit(self, form_match=form, form_submit="create", form_data=data,
                                                    path=path)
            body = utils.check_ui_response_basic_info(resp)

            # redirected response should be directly the list of users with the new one added
            utils.check_val_is_in("<h1>Users</h1>", body)
            utils.check_val_is_in("id=\"view_users_list\"", body)
            utils.check_val_is_in(self.test_user_name, body)

    @runner.MAGPIE_TEST_USERS
    def test_AddUser_FormSubmit_WithExtraUsernameRegex_InvalidBadUsername(self):
        """
        Check that the extra_user_name_regex setting is used to validate a new user name when the user name is
        valid according to that regex but not the ax.PARAM_REGEX.

        .. versionadded:: 3.37
        """
        utils.warn_version(self, "extra username regex added", "3.37", skip=True)
        with utils.mocked_get_settings(settings={"magpie.user_name_extra_regex": "^.*$"}):
            email = "{}@mail.com".format(self.test_user_name)  # the @ symbol is invalid according to the ax.PARAM_REGEX
            data = {"user_name": email, "group_name": get_constant("MAGPIE_USERS_GROUP"), "email": email,
                    "password": self.test_user_name, "confirm": self.test_user_name}
            path = "/ui/users/add"
            form = "add_user_form"
            resp = utils.TestSetup.check_FormSubmit(self, form_match=form, form_submit="create", form_data=data,
                                                    path=path)
            body = utils.check_ui_response_basic_info(resp)

            # the error message should indicate that the user name is invalid according to the original regex
            # (ax.PARAM_REGEX) not the extra regex
            msg = s.Users_CheckInfo_UserNameValue_BadRequestResponseSchema.description
            utils.check_val_is_in(msg, html.unescape(body))
            msg = s.Users_CheckInfo_UserNameValueExtraRegex_BadRequestResponseSchema.description
            utils.check_val_not_in(msg, html.unescape(body))

    @runner.MAGPIE_TEST_USERS
    def test_AddUser_FormSubmit_InvalidUsername_Uppercase(self):
        """
        Check that the form submit to create a user fails if the user name contains uppercase characters.

        .. versionadded:: 3.37.2
        """
        utils.warn_version(self, "do not allow case-insensitive matching usernames", "3.37.2", skip=True)
        data = {"user_name": self.test_user_name.upper(), "group_name": get_constant("MAGPIE_USERS_GROUP"),
                "email": "{}@mail.com".format(self.test_user_name), "password": self.test_user_name,
                "confirm": self.test_user_name}
        path = "/ui/users/add"
        form = "add_user_form"
        resp = utils.TestSetup.check_FormSubmit(self, form_match=form, form_submit="create", form_data=data,
                                                path=path)
        body = utils.check_ui_response_basic_info(resp)
        utils.check_val_is_in("Invalid 'user_name' value specified.", html.unescape(body))

    @runner.MAGPIE_TEST_USERS
    def test_AddUser_FormSubmit_InvalidUsername_Whitespace(self):
        """
        Check that the form submit to create a user fails if the user name contains whitespace characters.

        .. versionadded:: 3.37.2
        """
        utils.warn_version(self, "do not allow case-insensitive matching usernames", "3.37.2", skip=True)
        data = {"user_name": "a {}".format(self.test_user_name), "group_name": get_constant("MAGPIE_USERS_GROUP"),
                "email": "{}@mail.com".format(self.test_user_name), "password": self.test_user_name,
                "confirm": self.test_user_name}
        path = "/ui/users/add"
        form = "add_user_form"
        resp = utils.TestSetup.check_FormSubmit(self, form_match=form, form_submit="create", form_data=data,
                                                path=path)
        body = utils.check_ui_response_basic_info(resp)
        utils.check_val_is_in("Invalid 'user_name' value specified.", html.unescape(body))

    @runner.MAGPIE_TEST_STATUS
    def test_AddGroup_PageStatus(self):
        path = "/ui/groups/add"
        utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)
        # empty fields, same page but with 'incorrect' indicator due to invalid form inputs
        utils.TestSetup.check_UpStatus(self, method="POST", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    def test_AddService_PageStatus(self):
        path = "/ui/services/{}/add".format(self.test_service_type)
        utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)
        # empty fields, same page but with 'incorrect' indicator due to invalid form inputs
        utils.TestSetup.check_UpStatus(self, method="POST", path=path, expected_type=CONTENT_TYPE_HTML)

    @runner.MAGPIE_TEST_STATUS
    @runner.MAGPIE_TEST_USERS
    def test_GetUsersList_DisplayedStatuses(self):
        """
        Validate that UI user list page displays user account status with correct information for each user.
        """
        utils.warn_version(self, "user statuses displayed in UI user list page", "3.9.0", skip=True)

        # use known user names for test and ignore others that might exist in database from other test cases
        u1_name = "test-{}".format(uuid.uuid4())
        u2_name = "test-{}".format(uuid.uuid4())
        u3_name = "test-{}".format(uuid.uuid4())
        u4_name = "test-{}".format(uuid.uuid4())
        utils.TestSetup.create_TestGroup(self)
        for user_name in [u1_name, u2_name, u3_name, u4_name]:
            utils.TestSetup.create_TestUser(self, override_user_name=user_name)
        # assume special users are valid as they shouldn't have any associated webhook / applicable status
        anonym = get_constant("MAGPIE_ANONYMOUS_USER")
        admin = get_constant("MAGPIE_ADMIN_USER")
        good_users = {u1_name, u2_name, anonym, admin}
        bad_users = {u3_name, u4_name}
        test_users = good_users | bad_users

        # simulate bad status from webhook
        for user in bad_users:
            webhook_update_error_status(user)

        resp = utils.TestSetup.check_UpStatus(self, method="GET", path="/ui/users", expected_type=CONTENT_TYPE_HTML)
        user_forms = resp.forms  # every user is in a distinct form
        # filter only to users of this test to avoid failing side-effects from other test data
        test_user_forms = {user: utils.find_html_form(user_forms, {"user_name": user}) for user in test_users}
        utils.check_val_equal(len(test_user_forms), len(test_users), msg="Could not find all test user forms")
        # each form has an HTML body with 'status' in it
        # status is located on second column (index = 1) in older versions [user, status, buttons]
        # status is located on third column (index = 2) in newer versions [user, email, status, buttons]
        status_index = 2 if utils.TestSetup.get_Version(self) >= TestVersion("3.27.0") else 1
        html_search = [{"name": "form"}, {"class": ["list-row-even", "list-row-odd"]},
                       {"name": "td", "index": status_index}, {"class": ["status-container"]}]
        test_user_statuses = {user: utils.find_html_body_contents(form.html, html_search)
                              for user, form in test_user_forms.items()}
        for user in test_users:
            if user in bad_users:
                utils.check_val_not_in("OK", str(test_user_statuses[user]),
                                       msg="Expected user with 'error' status but was 'OK' instead.")
                utils.check_val_is_in("USER_STATUS_ERROR", str(test_user_statuses[user]),  # distinguish from 'Pending'
                                      msg="Expected user with 'error' status to display the correct error code.")
            else:
                utils.check_val_is_in("OK", str(test_user_statuses[user]), msg="Expected user to have 'OK' status.")

    @runner.MAGPIE_TEST_STATUS
    @runner.MAGPIE_TEST_USERS
    def test_GetUsersList_DisplayedEmails(self):
        """
        Validate that UI user list page displays user email next to its name.
        """
        utils.warn_version(self, "user emails displayed in UI user list page", "3.27.0", skip=True)

        un_anonym = get_constant("MAGPIE_ANONYMOUS_USER")
        un_admin = get_constant("MAGPIE_ADMIN_USER")
        ue_anonym = get_constant("MAGPIE_ANONYMOUS_EMAIL")
        ue_admin = get_constant("MAGPIE_ADMIN_EMAIL")
        u1_name = "test-{}".format(uuid.uuid4())
        u2_name = "test-{}".format(uuid.uuid4())
        test_users = [un_anonym, un_admin, u1_name, u2_name]
        expect_emails = {un_anonym: ue_anonym, un_admin: ue_admin}
        utils.TestSetup.create_TestGroup(self)
        for user_name in [u1_name, u2_name]:
            body = utils.TestSetup.create_TestUser(self, override_user_name=user_name)
            info = utils.TestSetup.get_UserInfo(self, override_body=body)
            expect_emails[user_name] = info["email"]

        resp = utils.TestSetup.check_UpStatus(self, method="GET", path="/ui/users", expected_type=CONTENT_TYPE_HTML)
        user_forms = resp.forms  # every user is in a distinct form
        # filter only to users of this test to avoid failing side-effects from other test data
        test_user_forms = {user: utils.find_html_form(user_forms, {"user_name": user}) for user in test_users}
        utils.check_val_equal(len(test_user_forms), len(test_users), msg="Could not find all test user forms")
        html_search = [{"name": "form"}, {"class": ["list-row-even", "list-row-odd"]},
                       {"name": "td", "index": 1}, {"name": "a", "attribute": "href"}]
        test_user_emails = {
            user: utils.find_html_body_contents(form.html, html_search)
            for user, form in test_user_forms.items()
        }
        utils.check_val_true(all(email.startswith("mailto:") for email in test_user_emails.values()),
                             msg="All emails should display links to send email.")
        test_emails_visible = {user: email.split(":")[-1] for user, email in test_user_emails.items()}
        utils.check_val_equal(test_emails_visible, expect_emails)

    @runner.MAGPIE_TEST_STATUS
    @runner.MAGPIE_TEST_USERS
    def test_GetUser_AdminPage_DisplayedStatus(self):
        utils.warn_version(self, "user status displayed in UI user info page", "3.9.0", skip=True)

        test_user = "test-{}".format(uuid.uuid4())
        utils.TestSetup.create_TestGroup(self)
        utils.TestSetup.create_TestUser(self, override_user_name=test_user)

        path = "/ui/users/{}/default".format(test_user)
        resp = utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)
        html_search = [
            {"class": ["content"]}, {"class": ["panel-box"]}, {"class": ["panel-body"]},        # main user info box
            {"class": ["panel-box"]}, {"class": ["panel-fields"]}, {"class": ["panel-line"]},   # sub 'details' box
            {"name": "tr", "index": 3}, {"name": "td", "index": 1}, {"class": ["status-container"]}   # user status
        ]
        user_status = utils.find_html_body_contents(resp, html_search)
        utils.check_val_is_in("OK", str(user_status))

        webhook_update_error_status(test_user)
        resp = utils.TestSetup.check_UpStatus(self, method="GET", path=path, expected_type=CONTENT_TYPE_HTML)
        user_status = utils.find_html_body_contents(resp, html_search)
        utils.check_val_not_in("OK", str(user_status))
        utils.check_val_is_in("USER_STATUS_ERROR", str(user_status))


@unittest.skipIf(six.PY2, "Unsupported Twitcher for MagpieAdapter in Python 2")
@pytest.mark.skipif(six.PY2, reason="Unsupported Twitcher for MagpieAdapter in Python 2")
class SetupMagpieAdapter(ConfigTestCase):
    """
    Configures all required :class:`MagpieAdapter` components to simulate how it would be loaded by `Twitcher` instance.

    Prepares references and provides :meth:`mock_request` method that can be employed to define a fake request similar
    to the ones that would be received by the proxy. This allows to test handling of the requests be the various
    components defined in the adapter.
    """
    adapter = None              # type: Optional[MagpieAdapter]
    session = None              # type: Optional[Session]
    cache_enabled = False       # type: bool
    cache_expire = None         # type: Optional[int]

    @classmethod
    def setup_adapter(cls, setup_cache=True):
        test_app = utils.get_app_or_url(cls)
        settings = test_app.app.registry.settings
        if setup_cache:
            utils.setup_cache_settings(settings, force=True, enabled=cls.cache_enabled, expire=cls.cache_expire)
        adapter = MagpieAdapter(settings)
        config = adapter.configurator_factory(settings)
        # making the app triggers creation of class instances from registry (eg: AuthN/AuthZ Policies)
        settings = config.registry.settings
        cls.test_adapter_app = TestApp(config.make_wsgi_app())
        cls.ows = adapter.owssecurity_factory(settings)
        cls.adapter = adapter
        # rebuild sub-classes and handles from scratch, ensure that nothing is persisted between tests
        # different adapter/twitcher cache/no-cache settings combinations are otherwise propagated inconsistently
        cls.adapter.reset()

    @utils.mocked_get_settings
    def mock_request(self, *args, **kwargs):
        """
        Set getters that are normally defined when running the full application.
        """
        # apply test app session cookies and default headers, but override with explicit params given as input
        param_cookies = kwargs.pop("cookies", {})
        param_headers = kwargs.pop("headers", {})
        test_cookies = self.test_cookies or {}
        test_headers = self.test_headers or {}
        test_cookies.update(param_cookies)
        test_headers.update(param_headers)
        if not self.cache_enabled:
            test_headers["Cache-Control"] = "no-cache"
        kwargs.update({"cookies": test_cookies, "headers": test_headers})

        # generate mocked request and getter methods
        request = utils.mock_request(*args, **kwargs)
        test_app = utils.get_app_or_url(self)
        registry = test_app.app.registry
        request.registry = registry
        settings = kwargs.get("settings")
        if settings:
            request.registry.settings.update(settings)  # noqa
        methods = registry.queryUtility(IRequestExtensions).descriptors
        # process the reify request methods as they would normally be generated by pyramid app
        # this ensures they become available as properties from the request (eg: request.db, request.user, etc.)
        # note: 'user' method depends on 'db', which itself depends on 'tm', ensure they are sorted
        force_order_methods = ["tm", "db", "user"]
        found_methods = [(name, methods[name]) for name in force_order_methods if name in methods]
        found_methods = found_methods + [(name, meth) for name, meth in methods.items() if name not in found_methods]
        for meth, reify in found_methods:
            # handle DB session manually, otherwise it gets duplicated and QueuePool limit gets reached
            if meth == "db":
                if not self.session:
                    self.session = reify.wrapped(request)
                setattr(request, meth, self.session)
            else:
                # depending if 'reify' was requested for property registration or not (eg: 'user')
                prop = reify.wrapped(request) if hasattr(reify, "wrapped") else reify.fget(request)
                setattr(request, meth, prop)
        return request


@unittest.skipIf(six.PY2, "Unsupported Twitcher with MagpieAdapter in Python 2")
@pytest.mark.skipif(six.PY2, reason="Unsupported Twitcher with MagpieAdapter in Python 2")
class SetupTwitcher(ConfigTestCase):
    """
    Configures a `Twitcher` web-test instance with configured :class:`MagpieAdapter` components.
    """
    test_twitcher_app = None    # type: Optional[TestApp]

    @property
    def magpie_settings(self):
        # type: () -> SettingsType
        test_app = utils.get_app_or_url(self)
        if test_app and not isinstance(test_app, str):
            return test_app.app.registry.settings
        return {}

    @property
    def twitcher_settings(self):
        # type: () -> SettingsType
        test_app = self.test_twitcher_app
        if test_app and not isinstance(test_app, str):
            return test_app.app.registry.settings
        return {}

    @property
    def settings(self):
        settings = deepcopy(self.magpie_settings)
        settings.update({
            key: value for key, value in self.twitcher_settings.items()
            if key.startswith("twitcher.")
        })
        return settings

    @classmethod
    def setup_twitcher(cls, settings=None):
        # type: (Optional[SettingsType]) -> None
        _settings = cls.settings.fget(cls())  # pylint: disable=E1111
        _settings.update(settings or {})
        cls.test_twitcher_app = utils.get_test_twitcher_app(_settings)
