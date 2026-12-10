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


def make_parser():
    # type: () -> argparse.ArgumentParser
    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument(
        "--ini",
        metavar="INI",
        dest="ini_config",
        default=get_constant("MAGPIE_INI_FILE_PATH"),
        help="Configuration INI file to retrieve database and/or API connection settings (default: %(default)s)."
    )
    parser.add_argument(
        "-u", "--url",
        help="URL used to access the magpie API service. (default: env variable: MAGPIE_URL)"
    )
    parser.add_argument(
        "-U", "--username",
        help="Admin username for magpie API login. (default: env variable: MAGPIE_ADMIN_USER)"
    )
    parser.add_argument(
        "-P", "--password",
        help="Admin password for magpie API login. (default: env variable: MAGPIE_ADMIN_PASSWORD"
    )
    parser.add_argument(
        "--db", "--database",
        action="store_true",
        help="Access the database directly instead of using the Magpie API."
    )
    parser.add_argument("-c", "--config", action="append", type=yaml.safe_load, required=True, help=(
        "Path to a single configuration file or a directory containing configuration file that contains permissions. "
        "Can also be a valid JSON or YAML string. "
        "The option can be specified multiple times to provide multiple lookup directories or specific files to load. "
        "Configuration files must be in JSON or YAML format, with their respective extensions, or the '.cfg' extension."
    ))
    make_logging_options(parser)
    return parser


def main(args=None, parser=None, namespace=None):
    # type: (Optional[Sequence[str]], Optional[argparse.ArgumentParser], Optional[argparse.Namespace]) -> Any
    if not parser:
        parser = make_parser()
    ns = parser.parse_args(args=args, namespace=namespace)
    setup_logger_from_options(LOGGER, ns)

    db_session = get_db_session_from_config_ini(ns.ini_config) if ns.db else None

    env = {
        "MAGPIE_URL": ns.url,
        "MAGPIE_ADMIN_USER": ns.username,
        "MAGPIE_ADMIN_PASSWORD": ns.password,
        "MAGPIE_INI_FILE_PATH": ns.ini_config,
    }
    settings = {**os.environ, **{var: val for var, val in env.items() if val is not None}}

    try:
        for config in ns.config:
            LOGGER.info("Processing: [%s]", config)
            magpie_register_permissions_from_config(config, settings=settings, db_session=db_session)
    except Exception as exc:
        LOGGER.error("Failed permissions parsing and update from specified configurations [%s].", str(exc))
        return 1
    return 0


if __name__ == "__main__":
    main()
