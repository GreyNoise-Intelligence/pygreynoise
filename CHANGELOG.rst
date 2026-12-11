=========
Changelog
=========

Version `3.2.2`_
================
**Date**: December 11, 2026

* API client:

  * `callback_file` and `callback_file_metadata` now use the `/v3/files/gnql` and `/v3/files/gnql/metadata` endpoints with `source=callback`. The `days` param is replaced by `query` (default `last_seen:7d`).

* Configuration:

  * `greynoise setup` creates the config directory with mode `0700` and the config file with mode `0600`, and tightens an existing config file to `0600`, since it stores the API key
  * The API key from `GREYNOISE_API_KEY` is no longer written to debug logs

* Dependencies:

  * Runtime dependencies are declared only in `pyproject.toml`; `requirements/common.txt` has been removed
  * Runtime dependencies use minimum versions without per-Python-version pins, so installers select the newest release compatible with each Python version
  * Lowered minimum versions of runtime dependencies on Python 3.10 and newer, so applications are not forced onto the latest releases

Version `3.2.1`_
================
**Date**: November 17, 2026

* API client:

  * `gnql_file`, `gnql_file_metadata`, `callback_file`, and `callback_file_metadata` accept `profile` and `format` params instead of hardcoded defaults.

Version `3.2.0`_
================
**Date**: November 4, 2026

* API client:

  * Corrected proxy settings for Psychic downloads/generation and IP Timeline
  * Psychic downloads and daily timeline lookups use the configured API server
  * `RateLimitError` now includes the API's 429 explanation, and the CLI prints it
  * Added Event Feed search, pull (fetch and optional acknowledge), and consumer management
  * `ip`, `quick`, and `ip_multi` send `workspace_labels`, defaulting to `greynoise,community`
  * Added `callback_file` and `gnql_file` functions to download the pre-built callback and GNQL SIEM files
  * Added `callback_file_metadata` and `gnql_file_metadata` functions to describe the pre-built files without downloading them

* CLI:

  * `feeds search` searches retained feed history without moving a consumer checkpoint
  * `feeds pull` fetches the next batch for a feed consumer and can acknowledge that batch
  * `feeds consumers` lists consumers, or creates, resets, or deletes one checkpoint
  * `ip`, `quick`, and `ip-multi` accept `--workspace-labels` and pass the value through to the API
  * IP text output lists the `source_workspaces` returned for the scopes that were queried
  * `ip --psychic --days` looks up an IP in a Psychic bitmap covering the last N days
  * Psychic text output shows the bitmap date, and says when the IP was not in that file
  * `psychic-download` and `psychic-generate` accept any model number and warn when it is not 1, 2, or 3

* Dependencies:

  * Runtime dependencies now declare a minimum version instead of an exact pin, so applications can install a newer compatible release
  * Updated `Click` to 8.5.0 on Python 3.10 and newer
  * Updated `click-repl` to 0.4.1 on Python 3.9 and newer
  * Updated `cachetools` to 7.2.8 on Python 3.10 and newer
  * Updated `maxminddb` to 3.2.0 on Python 3.10 and newer
  * Updated `more-itertools` to 11.2.1 on Python 3.11 and newer

Version `3.1.0`_
================
**Date**: July 9, 2026

* API client:

  * Added `psychic_lookup`, `psychic_lookup_ips`, `psychic_stats` functions to support Psychic API endpoints
  * Added `psychic_download_mmdb`, `psychic_download_bin`, `psychic_download_csv`, `psychic_generate_bitmap` functions to support Psychic file downloads
  * Added `cves` function to support bulk CVE lookup API endpoints
  * Added `callback_ip`, `callback_list`, `callback_export_ips`, `callback_overview` functions to support Callback API endpoints
  * Added `recall`, `recall_stats`, `recall_timeseries` functions to support Recall API endpoints
  * Updated the `timeline` and `timelinehourly` function
  * Updated the `filter` function to correctly handle v3 API response format
  * The `tags` function is now used instead of `metadata`, but is still available for backwards compatibility.
  * The `similar` function is deprecated and will be removed in a future version.
  * The `sensor_activity` and `sensor_activity_ips` functions are deprecated and will be removed in a future version.
  * The `timelinehourly` function is deprecated and will be removed in a future version.

* CLI:
  * Added `psychic-download` and `psychic-generate` commands to support Psychic file downloads
  * Updated `ip` command to support Psychic API endpoints with new `-p/--psychic` option
  * Added `callback` commands to support Callback API endpoints
  * Added `recall` commands to support Recall API endpoints
  * Removed `sensor-activity` command as it is deprecated and will be removed in a future version.
  * Removed `timelinehourly` command as it is deprecated and will be removed in a future version.
  * Removed not implemented commands `alerts`, `account`, `feedback`, `signature`, `interesting`.

* Dependencies:
  * Updated `requests` to version 2.34.2
  * Updated `more-itertools` to version 11.1.0
  * Updated `cachetools` to version 7.0.5
  * Updated `Click` to version 8.3.1
  * Updated `ansimarkup` to version 2.2.0
  * Updated `dict2xml` to version 1.7.8
  * Added `maxminddb` to version 3.1.1

Version `3.0.3`_
================
**Date**: May 15, 2026

* API client:
  * Add `exclude_fields` parameter to `query` command
  * Update `stats` to use v3 endpoint

Version `3.0.2`_
================
**Date**: March 10, 2026

* API client:
  * Update `proxy` parameter to be used for all API requests

Version `3.0.1`_
================
**Date**: June 18, 2025

* API client:
  * Updated `query` command to use GNQL Metadata endpoint when `exclude_raw` is True

Version `3.0.0`_
================
**Date**: June 02, 2025

* BREAKING CHANGES:

  * The `riot` command is deprecated and will be removed in a future version.
    Please use `ip` command instead.
  * Removed support for Python 3.6 and 3.7
  * Many schema changes to the API responses for the `ip`, `ip-multi`, and
    `query` commands
  * Updated API endpoints to v3 for `ip`, `ip-multi`, `quick`, and `query` commands
  * Updated Python version requirements to support Python 3.8 through 3.12
  * SDK now uses `api_config` object to initialize the API client
  * Use modern packaging metadata with pyproject.toml instead of setup.cfg

* API client:

  * Update `ip`, `ip-multi`, `quick`, and `query` commands to use new v3 endpoints
  * Update `ip`, `ip-multi`, `quick`, and `query` commands to return `business_service_intelligence` and
    `internet_scanner_intelligence` attributes
  * Added thread support for multi-lookup requests
  * Added `api_config` object to initialize the API client

* CLI:

  * Update `ip`, `ip-multi`, `quick`, and `query` commands to support new attributes

* Dependencies:

  * Updated `Click` to version 8.1.8
  * Updated `cachetools` to version 5.5.2
  * Updated `dict2xml` to version 1.7.6
  * Updated `jinja2` to version 3.1.6
  * Updated `more-itertools` to version 10.7.0
  * Updated `six` to version 1.17.0

Version `2.3.0`_
================
**Date**: July 30, 2024

* API client:

  * Add `cve` command to query the CVE lookup API

* CLI:

  * Add `cve` command to display result from CVE lookup API

* Dependencies:

  * Updated cachetools to version 5.4.0

Version `2.2.0`_
================
**Date**: June 11, 2024

* API client:

  * Update `analyze` command to use analysis endpoint
  * Add `persona_details` command to pull a sensor persona's details based on ID
  * Add `sensor_list` command to pull list of sensors from a users workspace, based on API key used
  * Add `sensor_activity` command to pull sensor activity feed from users workspace
  * Add `sensor_activity_ips` command to pull list of source ips from sensor activity feed

* CLI:

  * Update `analyze` output to match that of new endpoint response
  * Add `persona-details` command to display command response
  * Add `sensor-list` command to display command response
  * Add `sensor-activity` command to display command response

* Dependencies:

  * Updated Clic to version 8.1.7
  * Updated ansimarkup to version 2.1.0
  * Updated click-repl to version 0.3.0
  * Updated dict2xml to version 1.7.5
  * Updated jinja2 to version 3.1.4
  * Updated more-itertools to version 10.3.0 (for py3.8 and above only)
  * Updated requests to version 2.32.3

Version `2.1.0`_
================
**Date**: February 07, 2024

* API client:

  * None

* CLI:

  * Fixed stats command display to show correct countries
  * Fixed similar command to handle non-noise IP response

* Dependencies:

  * Updated requests to version 2.31.0
  * Updated cachetools to version 5.3.1
  * Removed ipaddress as a required package

Version `2.0.1`_
================
**Date**: April 14, 2023

* API client:

  * Updated timeline commands to support 90 day lookback period

* CLI:

  * Updated timeline commands to support 90 day lookback period

* Dependencies:

  * Updated ansimarkup to version 1.5.0
  * Updated dict2xml to version 1.7.3
  * Updated itertools to version 9.1.0
  * Updated requests to version 2.28.2

Version `2.0.0`_
================
**Date**: February 15, 2023

* BREAKING CHANGE:

  * Removed support for python 3.5

* API client:

  * Added `similar` command to support IP Similarity lookups
  * Added `timeline` command to support IP Time Series Single Attribute lookups
  * Added `timelinehourly` command to support IP Time Series Hourly Summary lookups
  * Added `timelinedaily` command to support IP Time Series Daily Summary lookups
  * Added `exclude_raw` parameter to query command to reduce issues with default behavior in integrations

* CLI:

  * Added `similar` command to support IP Similarity lookups
  * Added `timeline` command to support IP Time Series Single Attribute lookups
  * Added `timelinehourly` command to support IP Time Series Hourly Summary lookups
  * Added `timelinedaily` command to support IP Time Series Hourly Summary lookups

* Dependencies:

  * Updated dict2xml to version 1.7.2
  * Updated colorama to version 0.4.6
  * Updated cachetools to version 5.3.0

Version `1.3.0`_
================
**Date**: September 07, 2022

* API client:

  * Rework logging to remove structlog predefined logging to follow best practices
  * Update the `quick` command to use a POST API request instead of a GET API request
  * Fix bug with `ip_multi` preventing lists of more than 1000 entries from returning correct data
  * Fix bug with `ip_multi` when cache is disabled not returning correct values
  * Fix bug with `ip_multi` where `include_invalid` parameter was not working

* CLI:

  * None

* Dependencies:

  * Updated Click to 8.1.3
  * Updated colorama to 0.4.5
  * Updated jinja2 to 3.1.2
  * Updated more-itertools to 8.14.0
  * Update requests to 2.28.1
  * Removed structlog

Version `1.2.1`_
================
**Date**: June 03, 2022

* API client:

  * None

* CLI:

  * Add missing HASSH values to output for IP and QUERY commands
  * Remove unused PCAP command

* Dependencies:

  * Update jinja to 3.1.0
  * Update dict2xml to 1.7.1
  * Update Click to 8.1.2
  * Update more-itertools to 8.13.0
  * Update cachetools to 5.2.0

Version `1.2.0`_
================
**Date**: September 03, 2021

* API client:

  * Add ip_multi command to support bulk IP Context lookups
  * Fix issue with "include_invalid" option on quick command failing with "riot" key missing

* CLI:

  * Add ip-multi command to support bulk IP Context lookups
  * Add support for comma separated IP lists for ip-multi and quick commands
  * Add size and scroll arguments for query and stats command
  * Update quick command to not error completely when non-routable IP is passed as an input in a list

* Dependencies:

  * Added colorama dependency
  * Update Click to 8.0.3
  * Updated cachetools to 5.0.0
  * Updated jinja to 3.0.3
  * Updated more-itertools to 8.12.0
  * Updated requests to 2.27.1
  * Updated structlog to 21.5.0

Version `1.1.0`_
================
**Date**: June 23, 2021

* API client:

  * Update filter command to use new quick endpoint with noise/riot updates
  * Update analyze command to use new quick endpoint with noise/riot updates

* CLI:

  * Update quick command to handle quick endpoint noise/riot updates
  * Add support for RIOT trust_level output

* Dependencies:

  * Updated Click to 8.0.1

Version `1.0.0`_
================
**Date**: June 02, 2021

*** Removed Support for Python2 - BREAKING CHANGE ***

* API client:

  * Fixed error handling for both `error` and `message` responses
  * Implemented ipaddress package for IP validation to prevent non-routable IP addresses from being
    sent for query to the API

* CLI:

  * Updated warning messages to help identify invalid vs non-routable IPs

* Dependencies:

  * Updated cachetools to 4.2.2
  * Updated six to 1.16.0
  * Updated jinja2 to 3.0.1 for py36 and py37
  * Updated click-repl to 0.2.0
  * Updated more-itertools to 8.8.0

Version `0.9.1`_
================
**Date**: May 05, 2021

* CLI:

  * #465: Fixed error handling on expired API key

* Dependencies:

  * Updated cachetools to 4.2.2

Version `0.9.0`_
================
**Date**: April 21, 2021

* API client:

  * Removed rouge debug statement from analysis command

* CLI:

  * Fixed query command to display text output for queries with more than 10k results
    * Query now limits results to 10 on the text output

Version `0.8.0`_
================
**Date**: March 26, 2021

* API client:

  * Added support for Community API
  * Added information about "integration_name" parameter to docs
  * **BREAKING CHANGE** Updated test_connection() to use /ping endpoint and return API response
    message and exception instead of string values

* CLI:

  * Added support for Community API
  * Updated Analyze command to include RIOT
  * Changed default behavior to no longer use `query`.  Invalid commands return error now

* Dependencies:

  * Updated cachetools to 4.2.1
  * Updated jinja2 to 2.11.3
  * Updated more-itertools to 8.7.0
  * Update structlog to 21.1.0


Version `0.7.0`_
================
**Date**: January 07, 2021

* API client:

  * Add "include_invalid" option to QUICK lookup to return invalid IPs as part of the JSON response
  * Added support for new /riot endpoint
  * Updated logic in quick to better handle non-list format input ('ip_1,ip_2')instead of
    ['ip_1','ip_2']
  * Added ability to configure CACHE TTL and CACHE MAX SIZE instead of only using hardcoded defaults

* CLI:

  * Added support for new riot command
  * Updated json_formatter for query commands to return data only as New Line Delimited JSON

* Dependencies:

  * Updated sphinx to 3.4.0
  * Updated structlog to 20.2.0 for python 3.6 and 3.7

Version `0.6.0`_
================
**Date**: December 21, 2020

* API client:

  * Added ``test_connection`` method to allow for integrations to validate connection and API key

* CLI:

  * Added spoofable and CVE outputs where possible

* Both API client and CLI:

  * Fix IP_Validation method bug which was preventing valid IPs from being submitted

Version `0.5.0`_
================
**Date**: December 16, 2020

* API client:

  * add ``metadata`` method.
  * replace `dicttoxml` with `dict2xml` for license-compatibility.

* Both API client and CLI:

  * Update dependencies to the latest version
  * Add support for PROXY usage
  * Update the IP validator to ensure better validation

Version `0.4.1`_
================
**Date**: January 3, 2020

* API client:

  * add ``spoofable`` field.

Version `0.4.0`_
================
**Date**: November 18, 2019

* API client:

  * add ``interesting`` method.
  * add ``filter`` method.
  * add ``analyze`` method.
  * add ``scroll`` and ``size`` parameters to ``query`` method.
  * add ``api_server`` and ``integration_name`` parameters to ``__init__`` method.

* CLI:

  * add ``interesting`` subcommand.
  * add ``filter`` subcommand.
  * add ``analyze`` subcommand.
  * add ``api_server`` option to setup subcommand.

* Both API client and CLI:
  * use structlog logging library.

Version `0.3.0`_
================
**Date**: September 06, 2019

* API client:

  * rename API client methods to match CLI command names.
  * use LRU cache for IP context and quick check calls.

* CLI:

  * add help, repl and version subcommands.
  * global options moved to those subcommands where they apply.
  * make request timeout configurable.


Version `0.2.2`_
================
**Date**: August 28, 2019

* CLI:

  * fix ``setup`` subcommand when configuration directory doesn't exist.


Version `0.2.1`_
================
**Date**: August 28, 2019

* API client

  * Version sent in ``User-Agent`` header.
  * Raise ``RateLimitError`` on 429 response.

* CLI

  * Colored output.
  * Add ``-i / --input`` option.


Version `0.2.0`_
================
**Date**: August 21, 2019

* Complete codebase refactoring.


.. _`0.2.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/df4af7c392c50a5a0ebb5d761d7c67de6208c2c1...v0.2.0
.. _`0.2.1`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v0.2.0...v0.2.1
.. _`0.2.2`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v0.2.1...v0.2.2
.. _`0.3.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v0.2.2...v0.3.0
.. _`0.4.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v0.3.0...0.4.0
.. _`0.4.1`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v0.4.0...0.4.1
.. _`0.5.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v0.4.1...0.5.0
.. _`0.6.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v0.5.0...0.6.0
.. _`0.7.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v0.6.0...0.7.0
.. _`0.8.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v0.7.0...0.8.0
.. _`0.9.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v0.8.0...0.9.0
.. _`0.9.1`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v0.9.0...0.9.1
.. _`1.0.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v0.9.1...1.0.0
.. _`1.1.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v1.0.0...1.1.0
.. _`1.2.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v1.1.0...1.2.0
.. _`1.2.1`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v1.2.0...1.2.1
.. _`1.3.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v1.2.1...1.3.0
.. _`2.0.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v1.3.0...2.0.0
.. _`2.0.1`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v2.0.0...2.0.1
.. _`2.1.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v2.0.1...2.1.0
.. _`2.2.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v2.1.0...2.2.0
.. _`2.3.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v2.2.0...2.3.0
.. _`3.0.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v2.3.0...v3.0.0
.. _`3.0.1`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v3.0.0...v3.0.1
.. _`3.0.2`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v3.0.1...v3.0.2
.. _`3.0.3`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v3.0.2...v3.0.3
.. _`3.1.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v3.0.3...v3.1.0
.. _`3.2.0`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v3.1.0...3.2.0
.. _`3.2.1`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v3.2.0...3.2.1
.. _`3.2.2`: https://github.com/GreyNoise-Intelligence/pygreynoise/compare/v3.2.1...HEAD
