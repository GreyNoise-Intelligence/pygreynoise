"""Utility functions."""

import configparser
import logging
import os
import re
from datetime import date, datetime, timezone
from importlib import resources
from ipaddress import IPv6Address, ip_address

CONFIG_FILE = os.path.expanduser(os.path.join("~", ".config", "greynoise", "config"))
# Owner-only permissions: the config file contains the API key.
CONFIG_DIR_MODE = 0o700
CONFIG_FILE_MODE = 0o600
LOGGER = logging.getLogger(__name__)

DEFAULT_CONFIG = {
    "api_key": "",
    "api_server": "https://api.greynoise.io",
    "timeout": 60,
    "proxy": "",
    "offering": "enterprise",
    "cache_max_size": 1000000,
    "cache_ttl": 3600,
    "use_cache": True,
    "psychic": False,
    "psychic_model": 1,
    "psychic_cache_dir": "",
    "psychic_max_age_hours": 1,
}

_OPTIONAL_EMPTY_OMIT_KEYS = frozenset({"proxy", "psychic_cache_dir"})


def request_proxies(proxy):
    """Build a ``requests`` proxies mapping from a configured proxy URL.

    Empty or whitespace-only values return ``None`` so callers can omit the
    ``proxies`` argument and leave session and environment proxy settings
    (``HTTP_PROXY`` / ``HTTPS_PROXY``) intact. Passing an empty dict to
    ``requests`` is treated as an explicit empty override and can suppress
    environment proxies.

    :param proxy: Proxy URL (e.g. ``http://proxy.example:8080``), or empty.
    :type proxy: str or None
    :returns: ``{"http": url, "https": url}`` when *proxy* is set, else ``None``.
    :rtype: dict or None
    """
    if proxy is None:
        return None
    proxy_url = str(proxy).strip()
    if not proxy_url:
        return None
    return {"http": proxy_url, "https": proxy_url}


def _omit_empty_optional_config_options(config_parser):
    """Remove optional greynoise keys whose value is blank."""
    if not config_parser.has_section("greynoise"):
        return

    for key in _OPTIONAL_EMPTY_OMIT_KEYS:
        if config_parser.has_option("greynoise", key):
            if not config_parser.get("greynoise", key).strip():
                config_parser.remove_option("greynoise", key)


def load_config():
    """Load configuration.

    :returns:
        Current configuration based on configuration file and environment variables.
    :rtype: dict

    """
    config_parser = configparser.ConfigParser({key: str(value) for key, value in DEFAULT_CONFIG.items()})
    config_parser.add_section("greynoise")

    if os.path.isfile(CONFIG_FILE):
        LOGGER.debug("Parsing configuration file: %s...", CONFIG_FILE)
        with open(CONFIG_FILE) as config_file:
            config_parser.read_file(config_file)
    else:
        LOGGER.debug("Configuration file not found: %s", CONFIG_FILE)

    if "GREYNOISE_API_KEY" in os.environ:
        api_key = os.environ["GREYNOISE_API_KEY"]
        # Environment variable takes precedence over configuration file content
        config_parser.set("greynoise", "api_key", api_key)

    if "GREYNOISE_API_SERVER" in os.environ:
        api_server = os.environ["GREYNOISE_API_SERVER"]
        LOGGER.debug("API server found in environment variable: %s", api_server)
        # Environment variable takes precedence over configuration file content
        config_parser.set("greynoise", "api_server", api_server)

    if "GREYNOISE_TIMEOUT" in os.environ:
        timeout = os.environ["GREYNOISE_TIMEOUT"]
        try:
            int(timeout)
        except ValueError:
            timeout = DEFAULT_CONFIG["timeout"]
        # Environment variable takes precedence over configuration file content
        config_parser.set("greynoise", "timeout", str(timeout))

    if "GREYNOISE_PROXY" in os.environ:
        proxy = os.environ["GREYNOISE_PROXY"]
        LOGGER.debug("Proxy found in environment variable: %s", proxy)
        # Environment variable takes precedence over configuration file content
        config_parser.set("greynoise", "proxy", proxy)

    if "GREYNOISE_OFFERING" in os.environ:
        offering = os.environ["GREYNOISE_OFFERING"]
        LOGGER.debug("Offering found in environment variable: %s", offering)
        # Environment variable takes precedence over configuration file content
        config_parser.set("greynoise", "offering", offering)

    if "GREYNOISE_CACHE_MAX_SIZE" in os.environ:
        cache_max_size = os.environ["GREYNOISE_CACHE_MAX_SIZE"]
        try:
            int(cache_max_size)
        except ValueError:
            cache_max_size = DEFAULT_CONFIG["cache_max_size"]
        config_parser.set("greynoise", "cache_max_size", str(cache_max_size))

    if "GREYNOISE_CACHE_TTL" in os.environ:
        cache_ttl = os.environ["GREYNOISE_CACHE_TTL"]
        try:
            int(cache_ttl)
        except ValueError:
            cache_ttl = DEFAULT_CONFIG["cache_ttl"]
        config_parser.set("greynoise", "cache_ttl", str(cache_ttl))

    # validate config
    if config_parser.get("greynoise", "timeout"):
        try:
            int(config_parser.get("greynoise", "timeout"))
        except ValueError:
            config_parser.set("greynoise", "timeout", str(DEFAULT_CONFIG["timeout"]))
    if config_parser.get("greynoise", "cache_max_size"):
        try:
            int(config_parser.get("greynoise", "cache_max_size"))
        except ValueError:
            config_parser.set("greynoise", "cache_max_size", str(DEFAULT_CONFIG["cache_max_size"]))
    if config_parser.get("greynoise", "cache_ttl"):
        try:
            int(config_parser.get("greynoise", "cache_ttl"))
        except ValueError:
            config_parser.set("greynoise", "cache_ttl", str(DEFAULT_CONFIG["cache_ttl"]))

    if "GREYNOISE_PSYCHIC" in os.environ:
        config_parser.set("greynoise", "psychic", os.environ["GREYNOISE_PSYCHIC"])
    if "GREYNOISE_PSYCHIC_MODEL" in os.environ:
        config_parser.set("greynoise", "psychic_model", os.environ["GREYNOISE_PSYCHIC_MODEL"])
    if "GREYNOISE_PSYCHIC_CACHE_DIR" in os.environ:
        config_parser.set("greynoise", "psychic_cache_dir", os.environ["GREYNOISE_PSYCHIC_CACHE_DIR"])
    if "GREYNOISE_PSYCHIC_MAX_AGE_HOURS" in os.environ:
        config_parser.set(
            "greynoise",
            "psychic_max_age_hours",
            os.environ["GREYNOISE_PSYCHIC_MAX_AGE_HOURS"],
        )

    try:
        config_parser.getboolean("greynoise", "psychic")
    except ValueError:
        invalid_psychic = config_parser.get("greynoise", "psychic")
        LOGGER.warning(
            "Invalid psychic value %r; expected TRUE or FALSE. Defaulting to FALSE.",
            invalid_psychic,
        )
        config_parser.set("greynoise", "psychic", str(DEFAULT_CONFIG["psychic"]))
    try:
        config_parser.getint("greynoise", "psychic_model")
    except ValueError:
        config_parser.set("greynoise", "psychic_model", str(DEFAULT_CONFIG["psychic_model"]))
    try:
        config_parser.getint("greynoise", "psychic_max_age_hours")
    except ValueError:
        config_parser.set(
            "greynoise",
            "psychic_max_age_hours",
            str(DEFAULT_CONFIG["psychic_max_age_hours"]),
        )

    psychic_cache_dir_raw = config_parser.get("greynoise", "psychic_cache_dir").strip()
    psychic_cache_dir = psychic_cache_dir_raw or None

    return {
        "api_key": config_parser.get("greynoise", "api_key"),
        "api_server": config_parser.get("greynoise", "api_server"),
        "timeout": config_parser.getint("greynoise", "timeout"),
        "proxy": config_parser.get("greynoise", "proxy"),
        "offering": config_parser.get("greynoise", "offering"),
        "cache_max_size": config_parser.getint("greynoise", "cache_max_size"),
        "cache_ttl": config_parser.getint("greynoise", "cache_ttl"),
        "use_cache": config_parser.getboolean("greynoise", "use_cache"),
        "psychic": config_parser.getboolean("greynoise", "psychic"),
        "psychic_model": config_parser.getint("greynoise", "psychic_model"),
        "psychic_cache_dir": psychic_cache_dir,
        "psychic_max_age_hours": config_parser.getint("greynoise", "psychic_max_age_hours"),
    }


def save_config(config):
    """Save configuration.

    Merges into the existing file when present so keys not passed in ``config``
    (e.g. ``psychic_model``) are preserved.

    :param config: Data to be written to the configuration file.
    :type config:  dict

    """
    config_parser = configparser.ConfigParser()
    config_dir = os.path.dirname(CONFIG_FILE)
    # The config holds an API key, so keep the directory private to the current user.
    # ``mode`` is only applied to directories created here, not to existing ones.
    os.makedirs(config_dir, mode=CONFIG_DIR_MODE, exist_ok=True)

    if os.path.isfile(CONFIG_FILE):
        config_parser.read(CONFIG_FILE)
    if not config_parser.has_section("greynoise"):
        config_parser.add_section("greynoise")

    for key, value in DEFAULT_CONFIG.items():
        if not config_parser.has_option("greynoise", key):
            if key in _OPTIONAL_EMPTY_OMIT_KEYS and not str(value).strip():
                continue
            config_parser.set("greynoise", key, str(value))

    # Only set values that are provided in the config
    if "api_key" in config:
        config_parser.set("greynoise", "api_key", config["api_key"])
    if "api_server" in config:
        config_parser.set("greynoise", "api_server", config["api_server"])
    if "timeout" in config:
        config_parser.set("greynoise", "timeout", str(config["timeout"]))
    if "proxy" in config:
        proxy = config["proxy"]
        if proxy:
            config_parser.set("greynoise", "proxy", proxy)
        elif config_parser.has_option("greynoise", "proxy"):
            config_parser.remove_option("greynoise", "proxy")
    if "offering" in config:
        config_parser.set("greynoise", "offering", config["offering"])
    if "cache_max_size" in config:
        config_parser.set("greynoise", "cache_max_size", str(config["cache_max_size"]))
    if "cache_ttl" in config:
        config_parser.set("greynoise", "cache_ttl", str(config["cache_ttl"]))
    if "use_cache" in config:
        config_parser.set("greynoise", "use_cache", str(config["use_cache"]))
    if "psychic" in config:
        config_parser.set("greynoise", "psychic", str(config["psychic"]))
    if "psychic_model" in config:
        config_parser.set("greynoise", "psychic_model", str(config["psychic_model"]))
    if "psychic_cache_dir" in config:
        cache_dir = config["psychic_cache_dir"]
        if cache_dir:
            config_parser.set("greynoise", "psychic_cache_dir", str(cache_dir))
        elif config_parser.has_option("greynoise", "psychic_cache_dir"):
            config_parser.remove_option("greynoise", "psychic_cache_dir")
    if "psychic_max_age_hours" in config:
        config_parser.set(
            "greynoise",
            "psychic_max_age_hours",
            str(config["psychic_max_age_hours"]),
        )

    _omit_empty_optional_config_options(config_parser)

    # Create the file owner-only and tighten it before writing, so an existing
    # world-readable file never holds the API key while readable by others.
    fd = os.open(CONFIG_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, CONFIG_FILE_MODE)
    os.chmod(CONFIG_FILE, CONFIG_FILE_MODE)
    with open(fd, "w") as config_file:
        config_parser.write(config_file)


def validate_ip(ip, strict=True, print_warning=True):
    """Check if the IPv4 address is valid.

    :param ip_address: IPv4 address value to validate.
    :type ip_address: str
    :param strict: Whether to raise exception if validation fails.
    :type strict: bool
    :raises ValueError: When validation fails and strict is set to True.
    :type print_warning: bool
    :raises ValueError: By default, otherwise returns nothing

    """
    is_valid = False
    error_message = ""

    try:
        ip_address(ip)
        is_valid = True
    except ValueError:
        if print_warning:
            error_message = "Invalid IP address: {!r}".format(ip)
            LOGGER.warning(error_message)
        if strict:
            raise ValueError(error_message)
        return False

    if is_valid:
        if type(ip_address(ip)) is IPv6Address:
            error_message = "IPv6 addresses are not supported: {!r}".format(ip)
            if print_warning:
                LOGGER.warning(error_message)
            if strict:
                raise ValueError(error_message)
            return False
        else:
            is_routable = ip_address(ip).is_global
            if is_routable:
                return True
            else:
                error_message = "Non-Routable IP address: {!r}".format(ip)
                if print_warning:
                    LOGGER.warning(error_message)
                if strict:
                    raise ValueError(error_message)
                return False


def validate_timeline_field_value(field):
    """Check if the Timeline Field value is valid.

    :param field: field value to validate.
    :type field: str

    """
    valid_field_names = [
        "destination_port",
        "http_path",
        "http_user_agent",
        "source_asn",
        "source_org",
        "source_rdns",
        "tag_ids",
        "classification",
    ]

    if field in valid_field_names:
        return True
    else:
        raise ValueError(f"Field must be one of the following values: {valid_field_names}")


def validate_timeline_days(days):
    """Check if the Timeline Days value is valid.

    :param days: field value to validate.
    :type days: str

    """
    if isinstance(days, str):
        raise ValueError("Days must be a valid integer between 1 and 90.  Current input is a " "string.")
    if isinstance(days, int) and 1 <= int(days) <= 90:
        return True
    else:
        raise ValueError("Days must be a valid integer between 1 and 90.")


def validate_timeline_granularity(granularity):
    """Check if the Timeline granularity value is valid.

    :param granularity: field value to validate.
    :type granularity: str

    """
    if granularity != "1h" and granularity != "1d":
        raise ValueError("Granularity currently only supports a value of 1d or 1h")
    else:
        return True


def validate_similar_min_score(min_score):
    """Check if the Similarity min_score value is valid.

    :param min_score: field value to validate.
    :type min_score: str

    """
    if isinstance(min_score, str):
        raise ValueError("Min Score must be a valid integer between 0 and 100.  Current input is a " "string.")
    if isinstance(min_score, int) and 0 <= int(min_score) <= 100:
        return True
    else:
        raise ValueError("Min Score must be a valid integer between 0 and 100.")


def validate_cve_id(cve_id):
    """Check if provided value is a valid CVE ID

    :param cve_id: field value to validate.
    :type cve_id: str

    """
    # CVE regular expression
    cve_pattern = r"CVE-\d{4}-\d{4,7}"

    pattern = re.compile(cve_pattern)

    if not pattern.match(cve_id):
        raise ValueError("Invalid CVE ID format: {!r}".format(cve_id))
    else:
        return True


def _format_datetime_rfc3339_utc(dt):
    """Format a datetime as an RFC 3339 instant in UTC (suffix ``Z``)."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    frac = ""
    if dt.microsecond:
        frac = dt.strftime(".%f").rstrip("0").rstrip(".")
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + frac + "Z"


def normalize_rfc3339_datetime(value):
    """Parse *value* into an RFC 3339 / ISO 8601 string in UTC, or return ``None``.

    Used for API parameters (e.g. Recall ``start`` / ``end``) that require RFC 3339.

    Accepts:

    - ``None`` → ``None``
    - :class:`~datetime.datetime` (naive values are treated as UTC)
    - :class:`~datetime.date` → midnight UTC on that date
    - Unix timestamp as :class:`int` or :class:`float` (seconds since epoch, UTC)
    - Strings: RFC 3339 / ISO 8601 (including ``Z``), ``YYYY-MM-DD``, or
      ``YYYY-MM-DD HH:MM:SS`` (optional fractional seconds; naive → UTC)

    :param value: Raw start/end time from the caller
    :return: Normalized string or ``None``
    :raises TypeError: if *value* has an unsupported type
    :raises ValueError: if a string cannot be parsed

    """
    if value is None:
        return None
    if isinstance(value, bool):
        raise TypeError("start/end must not be a boolean")
    if isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
        return _format_datetime_rfc3339_utc(dt)
    if isinstance(value, datetime):
        return _format_datetime_rfc3339_utc(value)
    if isinstance(value, date):
        dt = datetime.combine(value, datetime.min.time(), tzinfo=timezone.utc)
        return _format_datetime_rfc3339_utc(dt)
    if not isinstance(value, str):
        raise TypeError(
            "start/end must be None, str, datetime, date, or numeric timestamp, not {!r}".format(type(value).__name__)
        )

    s = value.strip()
    if not s:
        raise ValueError("start/end datetime string is empty")

    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        try:
            dt = datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return _format_datetime_rfc3339_utc(dt)
        except ValueError:
            raise ValueError("Invalid calendar date: {!r}".format(value)) from None

    iso_candidate = s.replace("Z", "+00:00").replace("z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_candidate)
    except ValueError:
        dt = None
    if dt is not None:
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return _format_datetime_rfc3339_utc(dt)

    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            dt = datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
            return _format_datetime_rfc3339_utc(dt)
        except ValueError:
            continue

    raise ValueError("Could not parse datetime as RFC 3339 / ISO 8601: {!r}".format(value))


def load_template(template_name: str) -> str:
    """Load a template from the templates directory.

    Args:
        template_name: Name of the template to load

    Returns:
        Template content as a string
    """
    template_path = resources.files("greynoise").joinpath(f"templates/{template_name}")
    return template_path.read_text()
