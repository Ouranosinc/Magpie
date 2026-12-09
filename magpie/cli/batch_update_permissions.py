#!/usr/bin/env python3
"""
Magpie helper to create or delete a set of permissions.

When parsing permissions to create, any underlying user, group, or intermediate resource
that are missing, but that can be resolved with reasonable defaults or with an explicit
definition in the configuration file, will be dynamically created prior to setting the
corresponding permission on it. All referenced services should exist beforehand. Consider
using the 'register_providers' utility to register services beforehand as needed.

See https://pavics-magpie.readthedocs.io/en/latest/configuration.html#file-permissions-cfg for more details.
"""

import argparse
import os
from typing import TYPE_CHECKING

import yaml

from magpie.cli.utils import make_logging_options, setup_logger_from_options
from magpie.constants import get_constant
from magpie.db import get_db_session_from_config_ini
from magpie.register import magpie_register_permissions_from_config
from magpie.utils import get_logger

if TYPE_CHECKING:
    from typing import Any, Optional, Sequence


LOGGER = get_logger(__name__,
                    message_format="%(asctime)s - %(levelname)s - %(message)s",
                    datetime_format="%d-%b-%y %H:%M:%S", force_stdout=False)


def _set_env(env_var):
    def _(value, env_var_=env_var):
        if value is not None:
            os.environ[env_var_] = value
        return value
    return _


def _add_config_arg(parser):
    parser.add_argument("-c", "--config", action="append", type=yaml.safe_load, required=True, help=(
        "Path to a single configuration file or a directory containing configuration file that contains permissions. "
        "Can also be a valid JSON or YAML string. "
        "The option can be specified multiple times to provide multiple lookup directories or specific files to load. "
        "Configuration files must be in JSON or YAML format, with their respective extensions, or the '.cfg' extension."
    ))


def make_parser():
    # type: () -> argparse.ArgumentParser
    parser = argparse.ArgumentParser(description=__doc__)

    subparsers = parser.add_subparsers(help="run with API or directly access the database", dest="api_or_db")
    api_parser = subparsers.add_parser("api")
    db_parser = subparsers.add_parser("db")

    db_parser.add_argument(
        "--ini",
        metavar="INI",
        dest="ini_config",
        default=get_constant("MAGPIE_INI_FILE_PATH"),
        help="Configuration INI file to retrieve database connection settings (default: %(default)s)."
    )
    _add_config_arg(db_parser)
    make_logging_options(db_parser)

    api_parser.add_argument(
        "-u", "--url",
        type=_set_env("MAGPIE_URL"),
        help="URL used to access the magpie service. (default: env variable: MAGPIE_URL)"
    )
    api_parser.add_argument(
        "-U", "--username",
        type=_set_env("MAGPIE_ADMIN_USER"),
        help="Admin username for magpie login. (default: env variable: MAGPIE_ADMIN_USER)"
    )
    api_parser.add_argument(
        "-P", "--password",
        type=_set_env("MAGPIE_ADMIN_PASSWORD"),
        help="Admin password for magpie login. (default: env variable: MAGPIE_ADMIN_PASSWORD"
    )
    _add_config_arg(api_parser)
    make_logging_options(api_parser)
    return parser


def main(args=None, parser=None, namespace=None):
    # type: (Optional[Sequence[str]], Optional[argparse.ArgumentParser], Optional[argparse.Namespace]) -> Any
    if not parser:
        parser = make_parser()
    ns = parser.parse_args(args=args, namespace=namespace)
    setup_logger_from_options(LOGGER, ns)

    db_session = get_db_session_from_config_ini(ns.ini_config) if ns.api_or_db == "db" else None
    try:
        for config in ns.config:
            LOGGER.info("Processing: [%s]", config)
            magpie_register_permissions_from_config(config, settings=dict(os.environ), db_session=db_session)
    except Exception as exc:
        LOGGER.error("Failed permissions parsing and update from specified configurations [%s].", str(exc))
        return 1
    return 0


if __name__ == "__main__":
    main()
