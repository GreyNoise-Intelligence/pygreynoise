"""GreyNoise API client test cases."""

import gzip
import http.server
import io
import json
import threading
from unittest.mock import Mock, call, patch

import cachetools
import pytest
import requests

from greynoise.api import APIConfig, FileResult, GreyNoise
from greynoise.exceptions import RateLimitError, RequestFailure


@pytest.fixture
def client():
    """API client fixture."""
    config = APIConfig(
        api_key="<api_key>",
        api_server="https://api.greynoise.io",
        timeout=120,
        offering="enterprise",
        proxy=None,
        integration_name="test",
        cache_max_size=1000000,
        cache_ttl=3600,
        use_cache=True,
    )
    client = GreyNoise(config)
    yield client


@pytest.fixture
def client_without_cache():
    """API client without cache fixture."""
    config = APIConfig(
        api_key="<api_key>",
        api_server="https://api.greynoise.io",
        timeout=120,
        offering="enterprise",
        proxy=None,
        integration_name="test",
        use_cache=False,
        cache_max_size=1000000,
        cache_ttl=3600,
    )
    client = GreyNoise(config)
    yield client


class TestInit(object):
    """GreyNoise client initialization test cases."""

    def test_with_api_key(self):
        """Initialize client with API key."""
        api_key = "api-key"
        config = APIConfig(
            api_key=api_key,
            api_server="https://api.greynoise.io",
            timeout=60,
            proxy=None,
            offering="enterprise",
            integration_name="greynoise-python",
            use_cache=True,
        )
        client = GreyNoise(config)
        assert client.config.api_key == api_key
        assert client.config.api_server == "https://api.greynoise.io"
        assert client.config.timeout == 60
        assert client.config.proxy is None
        assert client.config.offering == "enterprise"
        assert client.config.integration_name == "greynoise-python"
        assert client.config.use_cache is True

    def test_without_api_key(self):
        """Initialize client without API key."""
        config = APIConfig(
            api_key=None,
            api_server="https://api.greynoise.io",
            timeout=60,
            proxy=None,
            offering="enterprise",
            integration_name="greynoise-python",
            use_cache=True,
        )
        client = GreyNoise(config)
        assert client.config.api_key is None
        assert client.config.api_server == "https://api.greynoise.io"
        assert client.config.timeout == 60
        assert client.config.proxy is None
        assert client.config.offering == "enterprise"
        assert client.config.integration_name == "greynoise-python"
        assert client.config.use_cache is True


class TestRequest:
    """Test request method parameters."""

    def test_request_method_parameters(self, client):
        """Test that request method parameters are passed correctly."""
        client._request = Mock(return_value={"success": True})
        client.request("test-endpoint", method="get")
        client._request.assert_called_once_with(
            "test-endpoint",
            method="get",
            params=None,
            json=None,
            files=None,
            extra_headers={"Accept": "application/json"},
            proxy=None,
        )

    def test_request_method_parameters_with_params(self, client):
        """Test that parameters are passed correctly."""
        client._request = Mock(return_value={"success": True})
        client.request("test-endpoint", method="get", params={"test": "param"})
        client._request.assert_called_once_with(
            "test-endpoint",
            method="get",
            params={"test": "param"},
            json=None,
            files=None,
            extra_headers={"Accept": "application/json"},
            proxy=None,
        )

    def test_request_method_parameters_with_json(self, client):
        """Test that JSON data is passed correctly."""
        client._request = Mock(return_value={"success": True})
        client.request("test-endpoint", method="post", json={"test": "data"})
        client._request.assert_called_once_with(
            "test-endpoint",
            method="post",
            params=None,
            json={"test": "data"},
            files=None,
            extra_headers={"Accept": "application/json"},
            proxy=None,
        )

    def test_request_method_parameters_with_files(self, client):
        """Test that file data is passed correctly."""
        client._request = Mock(return_value={"success": True})
        client.request("test-endpoint", method="post", files={"test": "file"})
        client._request.assert_called_once_with(
            "test-endpoint",
            method="post",
            params=None,
            json=None,
            files={"test": "file"},
            extra_headers={"Accept": "application/json"},
            proxy=None,
        )


class TestNotImplemented(object):
    """Greynoise client not implemented test cases."""

    def test_not_implemented(self, client):
        client._request = Mock()
        client.not_implemented("<subcommand>")


class TestAnalyze(object):
    """Greynoise client analyze test cases."""

    @pytest.fixture
    def client(self, client):
        """API client fixture with analyze method mocked."""
        client.analyze = Mock(
            return_value={
                "count": 1,
                "query": ["1.2.2.1"],
                "stats": {
                    "actors": [{"actor": "<actor_1>", "count": 1}],
                    "classifications": [
                        {"classification": "<classification_1>", "count": 1},
                        {"classification": "<classification_2>", "count": 1},
                    ],
                    "countries": [
                        {"country": "<country_1>", "count": 1},
                        {"country": "<country_2>", "count": 1},
                    ],
                    "operating_systems": [
                        {"operating_system": "<operating_system_1>", "count": 1},
                        {"operating_system": "<operating_system_2>", "count": 1},
                    ],
                    "tags": [
                        {"tag": "<tag_1>", "count": 1},
                        {"tag": "<tag_2>", "count": 1},
                    ],
                },
                "summary": {
                    "ip_count": 1,
                    "noise_ip_count": 1,
                    "riot_ip_count": 0,
                    "not_noise_ip_count": 0,
                    "noise_ip_ratio": 1.00,
                    "riot_ip_ratio": 0.0,
                },
            }
        )
        yield client

    @pytest.mark.parametrize(
        "text, expected_output",
        (
            (
                "1.2.2.1",
                {
                    "count": 1,
                    "query": ["1.2.2.1"],
                    "stats": {
                        "actors": [{"actor": "<actor_1>", "count": 1}],
                        "classifications": [
                            {"classification": "<classification_1>", "count": 1},
                            {"classification": "<classification_2>", "count": 1},
                        ],
                        "countries": [
                            {"country": "<country_1>", "count": 1},
                            {"country": "<country_2>", "count": 1},
                        ],
                        "operating_systems": [
                            {"operating_system": "<operating_system_1>", "count": 1},
                            {"operating_system": "<operating_system_2>", "count": 1},
                        ],
                        "tags": [
                            {"tag": "<tag_1>", "count": 1},
                            {"tag": "<tag_2>", "count": 1},
                        ],
                    },
                    "summary": {
                        "ip_count": 1,
                        "noise_ip_count": 1,
                        "riot_ip_count": 0,
                        "not_noise_ip_count": 0,
                        "noise_ip_ratio": 1.00,
                        "riot_ip_ratio": 0.0,
                    },
                },
            ),
        ),
    )
    def test_analyze(self, client, text, expected_output):
        """Analyze input text."""
        output = client.analyze(text)
        assert output == expected_output


class TestFilter(object):
    """GreyNoise client filter test cases."""

    @pytest.fixture
    def client(self, client):
        """API client fixture with quick method mocked."""
        client.quick = Mock(
            return_value=[
                {
                    "ip": "8.8.8.8",
                    "internet_scanner_intelligence": {"found": True},
                    "business_service_intelligence": {"found": True},
                },
                {
                    "ip": "123.123.123.123",
                    "internet_scanner_intelligence": {"found": False},
                    "business_service_intelligence": {"found": False},
                },
            ]
        )
        yield client

    @pytest.mark.parametrize(
        "text, expected_output",
        [
            (
                "8.8.8.8\n123.123.123.123\nnot an ip address",
                "<not-noise>123.123.123.123</not-noise>\nnot an ip address",
            ),
            (
                "8.8.8.8 123.123.123.123\nnot an ip address",
                ("<noise>8.8.8.8</noise> <not-noise>123.123.123.123</not-noise>\n" "not an ip address"),
            ),
        ],
    )
    def test_discard_noise(self, client, text, expected_output):
        """Discard lines with noisy IP addresses."""
        output = "".join(client.filter(text))
        assert output == expected_output

    @pytest.mark.parametrize(
        "text, expected_output",
        [
            (
                "8.8.8.8\n123.123.123.123\nnot an ip address",
                "<noise>8.8.8.8</noise>\n",
            ),
            (
                "8.8.8.8 123.123.123.123\nnot an ip address",
                "",
            ),
        ],
    )
    def test_select_noise(self, client, text, expected_output):
        """Select lines with noisy IP addresses."""
        output = "".join(client.filter(text, noise_only=True))
        assert output == expected_output


class TestIP(object):
    """GreyNoise client IP context test cases."""

    def test_ip(self, client):
        """Get IP address information."""
        ip_address = "8.8.8.8"
        expected_response = {}

        client._request = Mock(return_value=expected_response)
        response = client.ip(ip_address)
        client._request.assert_called_with(
            "v3/ip/{}".format(ip_address),
            params={"workspace_labels": "greynoise,community"},
        )
        assert response == expected_response

    def test_ip_with_cache(self, client):
        """Get IP address information with cache."""
        ip_address = "8.8.8.8"
        expected_response = {}

        client._request = Mock(return_value=expected_response)
        client.ip(ip_address)
        client._request.assert_called_with(
            "v3/ip/{}".format(ip_address),
            params={"workspace_labels": "greynoise,community"},
        )

        client._request.reset_mock()
        client.ip(ip_address)
        client._request.assert_not_called()

    def test_ip_without_cache(self, client_without_cache):
        """Get IP address information without cache."""
        client = client_without_cache
        ip_address = "8.8.8.8"
        expected_response = {}

        client._request = Mock(return_value=expected_response)
        client.ip(ip_address)
        client._request.assert_called_with(
            "v3/ip/{}".format(ip_address),
            params={"workspace_labels": "greynoise,community"},
        )

        client._request.reset_mock()
        client.ip(ip_address)
        client._request.assert_called_with(
            "v3/ip/{}".format(ip_address),
            params={"workspace_labels": "greynoise,community"},
        )

    def test_invalid_ip(self, client):
        """Get invalid IP address information."""
        invalid_ip = "not an ip address"
        client._request = Mock()

        with pytest.raises(ValueError) as exception:
            client.ip(invalid_ip)
        assert str(exception.value) == "Invalid IP address: {!r}".format(invalid_ip)

        client._request.assert_not_called()

    def test_ip_workspace_labels_passed_through(self, client):
        """Custom scopes are sent unchanged."""
        ip_address = "8.8.8.8"
        client._request = Mock(return_value={"ip": ip_address})

        client.ip(ip_address, workspace_labels="personal,not-a-scope")

        client._request.assert_called_with(
            "v3/ip/{}".format(ip_address),
            params={"workspace_labels": "personal,not-a-scope"},
        )

    def test_ip_default_labels_share_cache_with_explicit_value(self, client):
        """Omitting workspace_labels sends and caches greynoise,community."""
        ip_address = "8.8.8.8"
        client._request = Mock(return_value={"ip": ip_address})

        client.ip(ip_address)
        client.ip(ip_address, workspace_labels="greynoise,community")

        client._request.assert_called_once_with(
            "v3/ip/{}".format(ip_address),
            params={"workspace_labels": "greynoise,community"},
        )

    def test_ip_cache_is_scoped_by_workspace_labels(self, client):
        """Different dataset scopes do not share a cached IP response."""
        ip_address = "8.8.8.8"
        client._request = Mock(side_effect=[{"ip": ip_address, "n": 1}, {"ip": ip_address, "n": 2}])

        first = client.ip(ip_address, workspace_labels="greynoise")
        second = client.ip(ip_address, workspace_labels="community")

        assert first["n"] == 1
        assert second["n"] == 2
        assert client._request.call_count == 2

        client.ip(ip_address, workspace_labels="greynoise")
        assert client._request.call_count == 2


def _with_default_workspace_labels(expected_request):
    """Add the default workspace_labels query param to an expected API call."""
    return call(
        *expected_request.args,
        params={"workspace_labels": "greynoise,community"},
        **expected_request.kwargs,
    )


class TestQuick:
    """Test quick lookup functionality."""

    @pytest.mark.parametrize(
        "ip_addresses, expected_request, mock_response, expected_results",
        (
            (
                ["8.8.8.8", "67.68.68.79", "123.123.123.123"],
                call(
                    "v3/ip?quick=true",
                    method="post",
                    json={"ips": ["8.8.8.8", "67.68.68.79", "123.123.123.123"]},
                ),
                {
                    "data": [
                        {"code": "0x00", "ip": "8.8.8.8", "noise": False},
                        {"code": "0x01", "ip": "67.68.68.79", "noise": False},
                        {"code": "0x99", "ip": "123.123.123.123", "noise": False},
                    ]
                },
                [
                    {"code": "0x00", "ip": "8.8.8.8", "noise": False},
                    {"code": "0x01", "ip": "67.68.68.79", "noise": False},
                    {"code": "0x99", "ip": "123.123.123.123", "noise": False},
                ],
            ),
            (
                ["8.8.8.8", "not-an-ip", "123.123.123.123"],
                call(
                    "v3/ip?quick=true",
                    method="post",
                    json={"ips": ["8.8.8.8", "123.123.123.123"]},
                ),
                {
                    "data": [
                        {"code": "0x00", "ip": "8.8.8.8", "noise": False},
                        {"code": "0x99", "ip": "123.123.123.123", "noise": False},
                    ]
                },
                [
                    {"code": "0x00", "ip": "8.8.8.8", "noise": False},
                    {"code": "0x99", "ip": "123.123.123.123", "noise": False},
                ],
            ),
            (
                "8.8.8.8",
                call("v3/ip?quick=true", method="post", json={"ips": ["8.8.8.8"]}),
                {"data": [{"code": "0x00", "ip": "8.8.8.8", "noise": False}]},
                [{"code": "0x00", "ip": "8.8.8.8", "noise": False}],
            ),
            (
                ["not-an-ip#1", "8.8.8.8", "not-an-ip#2"],
                call("v3/ip?quick=true", method="post", json={"ips": ["8.8.8.8"]}),
                {
                    "data": [
                        {
                            "ip": "8.8.8.8",
                            "business_service_intelligence": {"found": False},
                        }
                    ],
                },
                [{"ip": "8.8.8.8", "business_service_intelligence": {"found": False}}],
            ),
        ),
    )
    def test_quick(self, client, ip_addresses, expected_request, mock_response, expected_results):
        """Get IP address noise status."""
        client._request = Mock(return_value=mock_response)
        results = client.quick(ip_addresses)
        client._request.assert_has_calls([_with_default_workspace_labels(expected_request)])
        assert results == expected_results

    @pytest.mark.parametrize(
        "ip_addresses, expected_request, mock_response",
        (
            (
                ["8.8.8.8", "67.68.68.79", "123.123.123.123"],
                call(
                    "v3/ip?quick=true",
                    method="post",
                    json={"ips": ["8.8.8.8", "67.68.68.79", "123.123.123.123"]},
                ),
                {
                    "data": [
                        {
                            "ip": "8.8.8.8",
                            "business_service_intelligence": {"found": False},
                        },
                        {
                            "ip": "67.68.68.79",
                            "business_service_intelligence": {"found": False},
                        },
                        {
                            "ip": "123.123.123.123",
                            "business_service_intelligence": {"found": False},
                        },
                    ]
                },
            ),
            (
                ["8.8.8.8", "not-an-ip", "123.123.123.123"],
                call(
                    "v3/ip?quick=true",
                    method="post",
                    json={"ips": ["8.8.8.8", "123.123.123.123"]},
                ),
                {
                    "data": [
                        {
                            "ip": "8.8.8.8",
                            "business_service_intelligence": {"found": False},
                        },
                        {
                            "ip": "123.123.123.123",
                            "business_service_intelligence": {"found": False},
                        },
                    ]
                },
            ),
            (
                "8.8.8.8",
                call("v3/ip?quick=true", method="post", json={"ips": ["8.8.8.8"]}),
                {
                    "data": [
                        {
                            "ip": "8.8.8.8",
                            "business_service_intelligence": {"found": False},
                        }
                    ]
                },
            ),
            (
                ["not-an-ip#1", "8.8.8.8", "not-an-ip#2"],
                call("v3/ip?quick=true", method="post", json={"ips": ["8.8.8.8"]}),
                {
                    "data": [
                        {
                            "ip": "8.8.8.8",
                            "business_service_intelligence": {"found": False},
                        }
                    ]
                },
            ),
        ),
    )
    def test_quick_with_cache(self, client, ip_addresses, expected_request, mock_response):
        """Get IP addresses noise status with cache."""
        # First call should hit the API
        client._request = Mock(return_value=mock_response)
        first_results = client.quick(ip_addresses)
        client._request.assert_has_calls([_with_default_workspace_labels(expected_request)])

        # Reset the mock
        client._request.reset_mock()

        # Second call should use cache
        second_results = client.quick(ip_addresses)
        client._request.assert_not_called()

        # Results should be the same
        assert first_results == second_results

        # Verify cache contents
        if isinstance(ip_addresses, str):
            ip_addresses = [ip_addresses]
        valid_ips = [ip for ip in ip_addresses if ip != "not-an-ip" and not ip.startswith("not-an-ip")]
        for ip in valid_ips:
            cache_key = (ip, "greynoise,community")
            assert cache_key in client.ip_quick_check_cache
            assert client.ip_quick_check_cache[cache_key] == next(
                (item for item in first_results if item["ip"] == ip), None
            )

    @pytest.mark.parametrize(
        "ip_addresses, expected_request, mock_response",
        (
            (
                ["8.8.8.8", "67.68.68.79", "123.123.123.123"],
                call(
                    "v3/ip?quick=true",
                    method="post",
                    json={"ips": ["8.8.8.8", "67.68.68.79", "123.123.123.123"]},
                ),
                {
                    "data": [
                        {
                            "ip": "8.8.8.8",
                            "business_service_intelligence": {"found": False},
                        },
                        {
                            "ip": "67.68.68.79",
                            "business_service_intelligence": {"found": False},
                        },
                        {
                            "ip": "123.123.123.123",
                            "business_service_intelligence": {"found": False},
                        },
                    ]
                },
            ),
            (
                ["8.8.8.8", "not-an-ip", "123.123.123.123"],
                call(
                    "v3/ip?quick=true",
                    method="post",
                    json={"ips": ["8.8.8.8", "123.123.123.123"]},
                ),
                {
                    "data": [
                        {
                            "ip": "8.8.8.8",
                            "business_service_intelligence": {"found": False},
                        },
                        {
                            "ip": "123.123.123.123",
                            "business_service_intelligence": {"found": False},
                        },
                    ]
                },
            ),
            (
                "8.8.8.8",
                call("v3/ip?quick=true", method="post", json={"ips": ["8.8.8.8"]}),
                {
                    "data": [
                        {
                            "ip": "8.8.8.8",
                            "business_service_intelligence": {"found": False},
                        }
                    ]
                },
            ),
            (
                ["not-an-ip#1", "8.8.8.8", "not-an-ip#2"],
                call("v3/ip?quick=true", method="post", json={"ips": ["8.8.8.8"]}),
                {
                    "data": [
                        {
                            "ip": "8.8.8.8",
                            "business_service_intelligence": {"found": False},
                        }
                    ]
                },
            ),
        ),
    )
    def test_quick_without_cache(self, client_without_cache, ip_addresses, expected_request, mock_response):
        """Get IP addresses noise status with cache."""
        client = client_without_cache
        client._request = Mock(return_value=mock_response)
        client.quick(ip_addresses)
        client._request.assert_has_calls([_with_default_workspace_labels(expected_request)])

        client._request.reset_mock()
        client.quick(ip_addresses)
        client._request.assert_has_calls([_with_default_workspace_labels(expected_request)])

    def test_quick_workspace_labels_passed_through(self, client):
        """Custom scopes are sent unchanged and cached separately."""
        client._request = Mock(
            side_effect=[
                {"data": [{"ip": "8.8.8.8", "n": 1}]},
                {"data": [{"ip": "8.8.8.8", "n": 2}]},
            ]
        )

        first = client.quick(["8.8.8.8"], workspace_labels="personal,not-a-scope")
        second = client.quick(["8.8.8.8"], workspace_labels="greynoise")

        assert first == [{"ip": "8.8.8.8", "n": 1}]
        assert second == [{"ip": "8.8.8.8", "n": 2}]
        assert client._request.call_args_list[0] == call(
            "v3/ip?quick=true",
            params={"workspace_labels": "personal,not-a-scope"},
            method="post",
            json={"ips": ["8.8.8.8"]},
        )
        client.quick(["8.8.8.8"], workspace_labels="personal,not-a-scope")
        assert client._request.call_count == 2

    def test_ip_multi_workspace_labels_passed_through(self, client):
        """Bulk context lookup sends workspace_labels as a query parameter."""
        client._request = Mock(return_value={"data": [{"ip": "8.8.8.8"}]})

        results = client.ip_multi(["8.8.8.8"], workspace_labels="community,personal")

        assert results == [{"ip": "8.8.8.8"}]
        client._request.assert_called_with(
            "v3/ip",
            params={"workspace_labels": "community,personal"},
            method="post",
            json={"ips": ["8.8.8.8"]},
        )


class TestSensorActivity(object):
    """GreyNoise client run Sensor Activity test cases."""

    def test_sensor_activity(self, client):
        """Deprecated sensor activity lookup returns a deprecation sentinel."""
        client._request = Mock()
        response = client.sensor_activity("workspace_id")
        assert response == (False, "Function deprecated")
        client._request.assert_not_called()

    def test_sensor_activity_with_filters(self, client):
        """Deprecated sensor activity lookup ignores filter parameters."""
        client._request = Mock()
        response = client.sensor_activity(
            "workspace_id",
            file_format="csv",
            start_time="2024-01-01",
            end_time="2024-01-02",
            persona_id="persona",
            source_ip="1.2.3.4",
            size=5,
            scroll="scroll",
            include_headers=True,
        )
        assert response == (False, "Function deprecated")
        client._request.assert_not_called()


class TestSensorActivityIps(object):
    """GreyNoise client sensor activity IP list test cases."""

    def test_sensor_activity_ips(self, client):
        """Deprecated sensor activity IP lookup returns a deprecation sentinel."""
        client._request = Mock()
        response = client.sensor_activity_ips("workspace_id")
        assert response == (False, "Function deprecated")
        client._request.assert_not_called()

    def test_sensor_activity_ips_with_filters(self, client):
        """Deprecated sensor activity IP lookup ignores filter parameters."""
        client._request = Mock()
        response = client.sensor_activity_ips(
            "workspace_id",
            file_format="csv",
            start_time="2024-01-01",
            end_time="2024-01-02",
            persona_id="persona",
            source_ip="1.2.3.4",
            size=5,
            scroll="scroll",
        )
        assert response == (False, "Function deprecated")
        client._request.assert_not_called()


class TestQuery(object):
    """GreyNoise client query test cases."""

    def test_query(self, client):
        """Run GNQL query."""
        query = "<query>"
        expected_response = []

        client._request = Mock(return_value=expected_response)
        response = client.query(query)
        client._request.assert_called_with("v3/gnql", params={"query": query, "quick": False})
        assert response == expected_response

    def test_query_with_size_and_scroll(self, client):
        """Run GNQL query with size and scroll parameters."""
        query = "<query>"
        expected_response = []

        client._request = Mock(return_value=expected_response)
        response = client.query(query, size=5, scroll="scroll")
        client._request.assert_called_with(
            "v3/gnql",
            params={"query": query, "quick": False, "size": 5, "scroll": "scroll"},
        )
        assert response == expected_response


class TestStats(object):
    """GreyNoise client run GNQL stats query test cases."""

    def test_stats(self, client):
        """Run GNQL stats query."""
        query = "<query>"
        expected_response = []

        client._request = Mock(return_value=expected_response)
        response = client.stats(query)
        client._request.assert_called_with("v3/gnql/stats", params={"query": query})
        assert response == expected_response


class TestMeta(object):
    """GreyNoise client run GNQL stats query test cases."""

    def test_metadata(self, client):
        """Run GNQL stats query."""
        expected_response = []

        client._request = Mock(return_value=expected_response)
        response = client.metadata()
        client._request.assert_called_with("v3/tags", params={})
        assert response == expected_response


class TestPing(object):
    """GreyNoise client run Ping test cases."""

    def test_ping(self, client):
        """Run ping test"""
        expected_response = {"message": "pong"}

        client._request = Mock(return_value=expected_response)
        response = client.test_connection()
        client._request.assert_called_with("ping")
        assert response == expected_response


class TestCVE(object):
    """GreyNoise client CVE lookup test cases."""

    def test_cve(self, client):
        """Get CVE details."""
        cve_id = "CVE-2021-44228"
        expected_response = {}

        client._request = Mock(return_value=expected_response)
        response = client.cve(cve_id)
        client._request.assert_called_with("v1/cve/{}".format(cve_id))
        assert response == expected_response

    def test_invalid_cve(self, client):
        """Get invalid CVE ID information."""
        invalid_cve = "not-a-cve"
        client._request = Mock()

        with pytest.raises(ValueError) as exception:
            client.cve(invalid_cve)
        assert str(exception.value) == f"Invalid CVE ID format: '{invalid_cve}'"
        client._request.assert_not_called()

    def test_community_offering(self, client):
        """Test CVE lookup with community offering."""
        client.offering = "community"
        response = client.cve("CVE-2021-44228")
        assert response == {"message": "CVE lookup is not supported with Community offering"}


class TestSimilar(object):
    """GreyNoise client Similar context test cases."""

    def test_similar(self, client):
        """Deprecated similar lookup returns a deprecation sentinel."""
        client._request = Mock()
        response = client.similar("8.8.8.8")
        assert response == (False, "Function deprecated")
        client._request.assert_not_called()

    def test_similar_with_limit_and_score(self, client):
        """Deprecated similar lookup ignores limit and score parameters."""
        client._request = Mock()
        response = client.similar("8.8.8.8", limit=10, min_score=80)
        assert response == (False, "Function deprecated")
        client._request.assert_not_called()

    def test_invalid_ip(self, client):
        """Deprecated similar lookup does not validate the IP address."""
        client._request = Mock()
        response = client.similar("not an ip address")
        assert response == (False, "Function deprecated")
        client._request.assert_not_called()

    def test_community_offering(self, client):
        """Deprecated similar lookup ignores offering."""
        client.offering = "community"
        client._request = Mock()
        response = client.similar("8.8.8.8")
        assert response == (False, "Function deprecated")
        client._request.assert_not_called()


class TestTimeline(object):
    """GreyNoise client Timeline test cases."""

    def test_timeline(self, client):
        """Get IP address timeline."""
        ip_address = "8.8.8.8"
        expected_response = {}

        client._request = Mock(return_value=expected_response)
        response = client.timeline(ip_address)
        client._request.assert_called_with("v3/noise/ips/{}/timeline?field=classification".format(ip_address))
        assert response == expected_response

    def test_invalid_ip(self, client):
        """Get invalid IP address information."""
        invalid_ip = "not an ip address"
        client._request = Mock()

        with pytest.raises(ValueError) as exception:
            client.timeline(invalid_ip)
        assert str(exception.value) == "Invalid IP address: {!r}".format(invalid_ip)

        client._request.assert_not_called()


class TestTimelineHourly(object):
    """GreyNoise client Timeline Hourly test cases."""

    def test_timelinehourly(self, client):
        """Deprecated hourly timeline lookup returns a deprecation sentinel."""
        client._request = Mock()
        response = client.timelinehourly("8.8.8.8")
        assert response == (False, "Function deprecated")
        client._request.assert_not_called()

    def test_invalid_ip(self, client):
        """Deprecated hourly timeline lookup does not validate the IP address."""
        client._request = Mock()
        response = client.timelinehourly("not an ip address")
        assert response == (False, "Function deprecated")
        client._request.assert_not_called()


def test_api_config():
    """Test API configuration initialization."""
    config = APIConfig(
        api_key="test-api-key",
        api_server="https://api.greynoise.io",
        timeout=30,
        proxy="http://proxy.example.com",
        offering="enterprise",
        integration_name="test",
        cache_max_size=2000000,
        cache_ttl=7200,
        use_cache=True,
    )
    assert config.api_key == "test-api-key"
    assert config.api_server == "https://api.greynoise.io"
    assert config.timeout == 30
    assert config.proxy == "http://proxy.example.com"
    assert config.offering == "enterprise"
    assert config.integration_name == "test"
    assert config.cache_max_size == 2000000
    assert config.cache_ttl == 7200
    assert config.use_cache is True


def test_api_client_initialization():
    """Test API client initialization with configuration."""
    config = APIConfig(
        api_key="test-api-key",
        api_server="https://api.greynoise.io",
        timeout=30,
        proxy="http://proxy.example.com",
        offering="enterprise",
        integration_name="test",
        cache_max_size=2000000,
        cache_ttl=7200,
        use_cache=True,
    )
    client = GreyNoise(config)
    assert client.config == config
    assert client.session is not None
    assert client.session.proxies == {
        "http": "http://proxy.example.com",
        "https": "http://proxy.example.com",
    }
    assert client.ip_quick_check_cache is not None
    assert client.ip_context_cache is not None


def test_api_client_empty_proxy_leaves_session_proxies_unset():
    """An empty configured proxy must not clear environment proxy support."""
    config = APIConfig(
        api_key="test-api-key",
        api_server="https://api.greynoise.io",
        timeout=30,
        proxy="",
        offering="enterprise",
        use_cache=True,
    )
    client = GreyNoise(config)
    assert client.session.proxies == {}
    assert client.session.trust_env is True


def test_api_client_request_omits_empty_proxies_kwarg():
    """_request must not pass proxies={} when no proxy is configured."""
    config = APIConfig(
        api_key="test-api-key",
        api_server="https://api.greynoise.io",
        timeout=30,
        proxy=None,
        offering="enterprise",
        use_cache=True,
    )
    client = GreyNoise(config)

    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.headers = {"Content-Type": "application/json"}
    mock_response.json = Mock(return_value={"ok": True})

    with patch.object(client.session, "get", return_value=mock_response) as mock_get:
        client._request("ping")
        assert mock_get.call_count == 1
        _, kwargs = mock_get.call_args
        assert "proxies" not in kwargs


def test_api_client_request_proxy_override():
    """An explicit proxy argument overrides the session for that request."""
    config = APIConfig(
        api_key="test-api-key",
        api_server="https://api.greynoise.io",
        timeout=30,
        proxy="http://session-proxy.example.com",
        offering="enterprise",
        use_cache=True,
    )
    client = GreyNoise(config)

    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.headers = {"Content-Type": "application/json"}
    mock_response.json = Mock(return_value={"ok": True})

    with patch.object(client.session, "get", return_value=mock_response) as mock_get:
        client._request("ping", proxy="http://override-proxy.example.com")
        _, kwargs = mock_get.call_args
        assert kwargs["proxies"] == {
            "http": "http://override-proxy.example.com",
            "https": "http://override-proxy.example.com",
        }


def test_psychic_receives_proxy_and_api_server_from_config():
    """GreyNoise must pass configured proxy and api_server into Psychic."""
    config = APIConfig(
        api_key="test-api-key",
        api_server="https://custom.greynoise.example",
        timeout=30,
        proxy="http://proxy.example.com",
        offering="enterprise",
        psychic=False,
        use_cache=True,
    )
    client = GreyNoise(config)

    with patch("greynoise.psychic.Psychic") as mock_psychic:
        mock_psychic.return_value = Mock()
        client._ensure_psychic_enabled(auto_download=False)
        mock_psychic.assert_called_once()
        kwargs = mock_psychic.call_args.kwargs
        assert kwargs["proxy"] == "http://proxy.example.com"
        assert kwargs["api_server"] == "https://custom.greynoise.example"


def test_timelinedaily_passes_proxy_and_base_url():
    """Daily timeline fetches must honor configured proxy and api_server."""
    config = APIConfig(
        api_key="test-api-key",
        api_server="https://custom.greynoise.example",
        timeout=30,
        proxy="http://proxy.example.com",
        offering="enterprise",
        use_cache=True,
    )
    client = GreyNoise(config)

    with patch("greynoise.api.get_greynoise_timeline", return_value={"data": []}) as mock_timeline:
        client.timelinedaily("8.8.8.8", days=7)
        mock_timeline.assert_called_once()
        kwargs = mock_timeline.call_args.kwargs
        assert kwargs["proxy"] == "http://proxy.example.com"
        assert kwargs["base_url"] == "https://custom.greynoise.example/v3"
        assert kwargs["days"] == 7


def test_api_client_request_retry():
    """Test API client request retry functionality."""
    config = APIConfig(
        api_key="test-api-key",
        api_server="https://api.greynoise.io",
        timeout=30,
        proxy="http://proxy.example.com",
        offering="enterprise",
        integration_name="test",
        use_cache=True,
    )
    client = GreyNoise(config)

    # Create mock responses with proper structure
    mock_response1 = Mock()
    mock_response1.status_code = 500
    mock_response1.headers = Mock()
    mock_response1.headers.get = Mock(return_value="application/json")
    mock_response1.text = '{"error": "Internal Server Error"}'
    mock_response1.json = Mock(return_value={"error": "Internal Server Error"})

    mock_response2 = Mock()
    mock_response2.status_code = 502
    mock_response2.headers = Mock()
    mock_response2.headers.get = Mock(return_value="application/json")
    mock_response2.text = '{"error": "Bad Gateway"}'
    mock_response2.json = Mock(return_value={"error": "Bad Gateway"})

    mock_response3 = Mock()
    mock_response3.status_code = 200
    mock_response3.headers = Mock()
    mock_response3.headers.get = Mock(return_value="application/json")
    mock_response3.text = '{"success": true}'
    mock_response3.json = Mock(return_value={"success": True})

    with patch.object(client.session, "get") as mock_get:
        # Set up the side effect to return our mock responses in sequence
        mock_get.side_effect = [mock_response1, mock_response2, mock_response3]

        # The first two calls should raise RequestFailure
        with pytest.raises(RequestFailure) as exc_info:
            client._request("test-endpoint")
        assert exc_info.value.args[0] == 500
        assert exc_info.value.args[1] == mock_response1.json.return_value

        with pytest.raises(RequestFailure) as exc_info:
            client._request("test-endpoint")
        assert exc_info.value.args[0] == 502
        assert exc_info.value.args[1] == mock_response2.json.return_value

        # The third call should succeed
        response = client._request("test-endpoint")
        assert response == mock_response3.json.return_value
        assert mock_get.call_count == 3


def test_api_client_parallel_processing():
    """Test API client parallel processing functionality."""
    config = APIConfig(
        api_key="test-api-key",
        api_server="https://api.greynoise.io",
        timeout=30,
        proxy="http://proxy.example.com",
        offering="enterprise",
        integration_name="test",
        use_cache=True,
    )
    client = GreyNoise(config)

    def process_func(items):
        return {"data": [{"processed": item} for item in items]}

    items = list(range(100))
    results = client._process_batch_parallel(items, process_func, batch_size=10, max_workers=5)

    assert isinstance(results, dict)
    assert "data" in results
    assert len(results["data"]) == 100
    assert all(isinstance(result, dict) and "processed" in result for result in results["data"])


class TestErrorHandling:
    """Test error handling scenarios."""

    def test_rate_limiting(self, client):
        """Test handling of rate limiting responses."""
        client._request = Mock(side_effect=RequestFailure(429, {"error": "Rate limit exceeded"}))
        with pytest.raises(RequestFailure) as exc_info:
            client.ip("8.8.8.8")
        assert exc_info.value.args[0] == 429
        assert exc_info.value.args[1] == {"error": "Rate limit exceeded"}

    def test_rate_limit_error_carries_response_body(self, client):
        """A 429 response surfaces the explanation the API sent."""
        body = {"message": "Your plan does not include this endpoint", "status": "error"}

        mock_response = Mock()
        mock_response.status_code = 429
        mock_response.headers = {"Content-Type": "application/json"}
        mock_response.json = Mock(return_value=body)

        with patch.object(client.session, "get", return_value=mock_response):
            with pytest.raises(RateLimitError) as exc_info:
                client._request("test-endpoint")

        error = exc_info.value
        assert error.status_code == 429
        assert error.body == body
        assert error.message == "Your plan does not include this endpoint"
        assert str(error) == "rate limit exceeded (HTTP 429): Your plan does not include this endpoint"

    def test_network_timeout(self, client):
        """Test handling of network timeouts."""
        client._request = Mock(side_effect=RequestFailure(504, {"error": "Gateway timeout"}))
        with pytest.raises(RequestFailure) as exc_info:
            client.ip("8.8.8.8")
        assert exc_info.value.args[0] == 504
        assert exc_info.value.args[1] == {"error": "Gateway timeout"}

    def test_invalid_api_key(self, client):
        """Test handling of invalid API key."""
        client._request = Mock(side_effect=RequestFailure(401, {"error": "Invalid API key"}))
        with pytest.raises(RequestFailure) as exc_info:
            client.ip("8.8.8.8")
        assert exc_info.value.args[0] == 401
        assert exc_info.value.args[1] == {"error": "Invalid API key"}


class TestCacheBehavior:
    """Test cache behavior scenarios."""

    def test_cache_invalidation(self, client):
        """Test cache invalidation when TTL expires."""
        # Set a short TTL
        client.config.cache_ttl = 1

        client.ip_context_cache = cachetools.TTLCache(maxsize=client.config.cache_max_size, ttl=client.config.cache_ttl)

        # First request
        mock_response = {
            "ip": "8.8.8.8",
            "internet_scanner_intelligence": {"found": True},
            "business_service_intelligence": {"found": False},
        }
        client._request = Mock(return_value=mock_response)
        first_result = client.ip("8.8.8.8")
        assert first_result == mock_response
        assert ("8.8.8.8", "greynoise,community") in client.ip_context_cache

        # Wait for TTL to expire
        import time

        time.sleep(1.1)  # Wait slightly longer than TTL

        # Second request should hit API again
        client._request.reset_mock()  # Reset the mock to track new calls
        second_result = client.ip("8.8.8.8")
        assert second_result == mock_response
        assert client._request.call_count == 1  # Should make one new API call

    def test_cache_size_limit(self, client):
        """Test cache size limit enforcement."""
        # Set a small cache size
        client.config.cache_max_size = 2

        # Reinitialize cache with new max_size
        client.ip_context_cache = cachetools.TTLCache(maxsize=client.config.cache_max_size, ttl=client.config.cache_ttl)

        # First request - should be cached
        mock_response1 = {
            "ip": "8.8.8.8",
            "internet_scanner_intelligence": {"found": True},
            "business_service_intelligence": {"found": False},
        }
        client._request = Mock(return_value=mock_response1)
        result1 = client.ip("8.8.8.8")
        assert result1 == mock_response1
        assert ("8.8.8.8", "greynoise,community") in client.ip_context_cache
        assert client.ip_context_cache[("8.8.8.8", "greynoise,community")] == mock_response1

        # Second request - should be cached
        mock_response2 = {
            "ip": "1.1.1.1",
            "internet_scanner_intelligence": {"found": True},
            "business_service_intelligence": {"found": False},
        }
        client._request = Mock(return_value=mock_response2)
        result2 = client.ip("1.1.1.1")
        assert result2 == mock_response2
        assert ("1.1.1.1", "greynoise,community") in client.ip_context_cache
        assert client.ip_context_cache[("1.1.1.1", "greynoise,community")] == mock_response2
        assert len(client.ip_context_cache) == 2

        # Third request - should cause first item to be evicted
        mock_response3 = {
            "ip": "9.9.9.9",
            "internet_scanner_intelligence": {"found": True},
            "business_service_intelligence": {"found": False},
        }
        client._request = Mock(return_value=mock_response3)
        result3 = client.ip("9.9.9.9")
        assert result3 == mock_response3
        assert ("9.9.9.9", "greynoise,community") in client.ip_context_cache
        assert client.ip_context_cache[("9.9.9.9", "greynoise,community")] == mock_response3

        # Verify cache state
        assert len(client.ip_context_cache) == 2
        assert ("8.8.8.8", "greynoise,community") not in client.ip_context_cache  # First item should be evicted
        assert ("1.1.1.1", "greynoise,community") in client.ip_context_cache  # Second item should remain
        assert ("9.9.9.9", "greynoise,community") in client.ip_context_cache  # Third item should remain

        # Verify cache hits
        client._request.reset_mock()
        result = client.ip("1.1.1.1")  # Should be a cache hit
        assert result == mock_response2
        client._request.assert_not_called()  # Should not make API call

        result = client.ip("9.9.9.9")  # Should be a cache hit
        assert result == mock_response3
        client._request.assert_not_called()  # Should not make API call

        # Test cache miss for evicted item
        client._request = Mock(return_value=mock_response1)  # Reset mock with original response
        result = client.ip("8.8.8.8")  # Should be a cache miss
        assert result == mock_response1
        client._request.assert_called_once()  # Should make API call

    def test_cache_ttl_behavior(self, client):
        """Test cache TTL behavior."""
        # Set a short TTL
        client.config.cache_ttl = 1

        client.ip_context_cache = cachetools.TTLCache(maxsize=client.config.cache_max_size, ttl=client.config.cache_ttl)

        # First request
        mock_response = {
            "ip": "8.8.8.8",
            "internet_scanner_intelligence": {"found": True},
            "business_service_intelligence": {"found": False},
        }
        client._request = Mock(return_value=mock_response)
        first_result = client.ip("8.8.8.8")
        assert first_result == mock_response

        # Wait for TTL to expire
        import time

        time.sleep(1.1)

        # Second request should hit API again
        second_result = client.ip("8.8.8.8")
        assert second_result == mock_response
        assert client._request.call_count == 2


FEED_ID = "11111111-1111-4111-8111-111111111111"


class TestFeeds(object):
    """Event Feed API methods."""

    def test_search_sends_filters(self, client):
        client._request = Mock(return_value={"events": [], "has_more": False})
        result = client.feed_search(
            feed_ids=[FEED_ID],
            event_types=["tag-spike"],
            ip="8.8.8.8",
            from_time="24h",
            limit=10,
        )
        assert result["has_more"] is False
        client._request.assert_called_once_with(
            "v3/feeds/events/search",
            method="post",
            json={
                "feed_ids": [FEED_ID],
                "event_types": ["tag-spike"],
                "ip": "8.8.8.8",
                "from": "24h",
                "limit": 10,
            },
        )

    def test_search_cursor_is_sent_alone(self, client):
        client._request = Mock(return_value={"events": []})
        client.feed_search(cursor="next-page", limit=25)
        client._request.assert_called_once_with(
            "v3/feeds/events/search",
            method="post",
            json={"cursor": "next-page", "limit": 25},
        )

    def test_search_cursor_rejects_other_filters(self, client):
        client._request = Mock()
        with pytest.raises(ValueError, match="search cursor"):
            client.feed_search(cursor="next-page", ip="8.8.8.8")
        client._request.assert_not_called()

    def test_pull_fetches_without_acknowledging(self, client):
        client._request = Mock(return_value={"events": [{"event_type": "tag-spike"}], "cursor": "abc"})
        result = client.feed_pull(FEED_ID, consumer="worker-1", limit=5)
        assert "acknowledgement" not in result
        client._request.assert_called_once_with(
            "v3/feeds/{}/events".format(FEED_ID),
            params={"consumer": "worker-1", "limit": 5},
        )

    def test_pull_ack_acknowledges_returned_cursor(self, client):
        fetch = {"events": [{"event_type": "tag-spike"}], "cursor": "abc", "has_more": True}
        ack = {"consumer": "default", "cursor": "abc", "advanced": True}
        client._request = Mock(side_effect=[fetch, ack])
        result = client.feed_pull(FEED_ID, ack=True)
        assert result["acknowledgement"]["advanced"] is True
        assert client._request.call_args_list == [
            call("v3/feeds/{}/events".format(FEED_ID), params={"consumer": "default"}),
            call(
                "v3/feeds/{}/events/ack".format(FEED_ID),
                method="post",
                json={"cursor": "abc", "consumer": "default"},
            ),
        ]

    def test_pull_cursor_acknowledges_without_fetching(self, client):
        client._request = Mock(return_value={"advanced": False, "consumer": "default"})
        client.feed_pull(FEED_ID, cursor="abc")
        client._request.assert_called_once_with(
            "v3/feeds/{}/events/ack".format(FEED_ID),
            method="post",
            json={"cursor": "abc", "consumer": "default"},
        )

    def test_consumers_list_create_reset_and_delete(self, client):
        client._request = Mock(return_value={"consumers": []})
        client.feed_consumers(FEED_ID)
        client._request.assert_called_with("v3/feeds/{}/consumers".format(FEED_ID))

        client._request = Mock(return_value={"name": "worker-1"})
        client.feed_consumers(FEED_ID, action="create", consumer="worker-1")
        client._request.assert_called_with(
            "v3/feeds/{}/consumers".format(FEED_ID),
            method="post",
            json={"consumer": "worker-1"},
        )

        client._request = Mock(return_value={"name": "worker-1", "status": "active"})
        client.feed_consumers(FEED_ID, action="reset", consumer="worker-1")
        client._request.assert_called_with(
            "v3/feeds/{}/consumers/worker-1/reset".format(FEED_ID),
            method="post",
        )

        client._request = Mock(return_value="")
        deleted = client.feed_consumers(FEED_ID, action="delete", consumer="worker-1")
        assert deleted == {"feed_id": FEED_ID, "consumer": "worker-1", "deleted": True}
        client._request.assert_called_with(
            "v3/feeds/{}/consumers/worker-1".format(FEED_ID),
            method="delete",
        )

    def test_invalid_feed_and_consumer_are_rejected(self, client):
        client._request = Mock()
        with pytest.raises(ValueError, match="UUID"):
            client.feed_pull("not-a-feed")
        with pytest.raises(ValueError, match="consumer"):
            client.feed_consumers(FEED_ID, action="create", consumer="bad name")
        with pytest.raises(ValueError, match="event type"):
            client.feed_search(event_types=["session-received"])
        client._request.assert_not_called()

    def test_community_offering_does_not_call_the_api(self, client):
        client.offering = "community"
        client._request = Mock()
        assert "not supported" in client.feed_search()["message"]
        assert "not supported" in client.feed_pull(FEED_ID)["message"]
        assert "not supported" in client.feed_consumers(FEED_ID)["message"]
        client._request.assert_not_called()


def _file_response(status_code, body=b"", headers=None):
    response = requests.Response()
    response.status_code = status_code
    response.headers.update(headers or {})
    response.raw = io.BytesIO(body)
    return response


class _BrokenStream(io.BytesIO):
    def read(self, *args, **kwargs):
        raise requests.exceptions.ChunkedEncodingError("connection reset")


FILE_ENDPOINTS = [
    pytest.param(
        lambda c, output, **kw: c.callback_file(output, **kw),
        "https://api.greynoise.io/v3/files/gnql",
        {"query": "last_seen:7d", "source": "callback", "format": "csv", "profile": "ngsiem-callback"},
        id="callback",
    ),
    pytest.param(
        lambda c, output, **kw: c.gnql_file("last_seen:1d", output, **kw),
        "https://api.greynoise.io/v3/files/gnql",
        {"query": "last_seen:1d", "format": "csv", "profile": "ngsiem"},
        id="gnql",
    ),
]


@pytest.mark.parametrize("download, url, params", FILE_ENDPOINTS)
class TestFiles:
    """Pre-built file downloads (``/v3/files``)."""

    def test_ok_writes_path(self, client, tmp_path, download, url, params):
        body = b"source.ip\r\n198.51.100.42\r\n"
        headers = {
            "X-GreyNoise-Generated-At": "2026-10-29T10:00:00Z",
            "X-GreyNoise-Row-Count": "1",
            "X-GreyNoise-Total-Count": "5",
            "X-GreyNoise-Truncated": "true",
        }
        client._file_session.get = Mock(return_value=_file_response(200, body, headers))
        output = tmp_path / "feed.csv"

        result = download(client, str(output), integration="crowdstrike-ngsiem/3.1.0")

        assert result == FileResult(
            status="ok",
            generated_at="2026-10-29T10:00:00Z",
            row_count=1,
            total_count=5,
            truncated=True,
        )
        assert output.read_bytes() == body
        assert [p.name for p in tmp_path.iterdir()] == ["feed.csv"]
        args, kwargs = client._file_session.get.call_args
        assert args == (url,)
        assert kwargs["params"] == params
        assert kwargs["stream"] is True
        assert kwargs["headers"]["key"] == "<api_key>"
        assert kwargs["headers"]["X-GreyNoise-Integration"] == "crowdstrike-ngsiem/3.1.0"

    def test_ok_writes_file_object(self, client, download, url, params):
        client._file_session.get = Mock(return_value=_file_response(200, b"source.ip\r\n"))
        output = io.BytesIO()

        result = download(client, output)

        assert result == FileResult(status="ok")
        assert output.getvalue() == b"source.ip\r\n"
        assert "X-GreyNoise-Integration" not in client._file_session.get.call_args[1]["headers"]

    @pytest.mark.parametrize("header, expected", [(None, None), ("false", False), ("true", True)])
    def test_truncated_reported_only_when_sent(self, client, download, url, params, header, expected):
        headers = {} if header is None else {"X-GreyNoise-Truncated": header}
        client._file_session.get = Mock(return_value=_file_response(200, headers=headers))

        result = download(client, io.BytesIO())

        assert result.truncated is expected

    def test_provisioning(self, client, tmp_path, download, url, params):
        body = json.dumps({"status": "provisioning"}).encode()
        headers = {"Retry-After": "60", "Content-Type": "application/json"}
        client._file_session.get = Mock(return_value=_file_response(202, body, headers))
        output = tmp_path / "feed.csv"

        result = download(client, str(output))

        assert result == FileResult(status="provisioning", retry_after=60)
        assert not output.exists()

    @pytest.mark.parametrize(
        "status_code, error",
        [
            (400, {"error": "query is required"}),
            (401, {"message": "invalid key"}),
            (403, {"error": "feature not allowed"}),
            (500, {"error": "failed to retrieve feed"}),
            (503, {"error": "retry later"}),
        ],
    )
    def test_error(self, client, tmp_path, download, url, params, status_code, error):
        response = _file_response(status_code, json.dumps(error).encode(), {"Content-Type": "application/json"})
        client._file_session.get = Mock(return_value=response)
        output = tmp_path / "feed.csv"

        with pytest.raises(RequestFailure) as exc:
            download(client, str(output))

        assert exc.value.args == (status_code, error)
        assert not output.exists()

    def test_rate_limited(self, client, tmp_path, download, url, params):
        body = json.dumps({"error": "fetched too often"}).encode()
        client._file_session.get = Mock(return_value=_file_response(429, body, {"Content-Type": "application/json"}))

        with pytest.raises(RateLimitError) as exc:
            download(client, str(tmp_path / "feed.csv"))

        assert exc.value.args == (429, {"error": "fetched too often"})

    def test_connection_error(self, client, tmp_path, download, url, params):
        client._file_session.get = Mock(side_effect=requests.exceptions.ConnectionError("refused"))

        with pytest.raises(RequestFailure) as exc:
            download(client, str(tmp_path / "feed.csv"))

        assert exc.value.args == (0, "refused")

    def test_interrupted_stream_keeps_previous_file(self, client, tmp_path, download, url, params):
        response = _file_response(200)
        response.raw = _BrokenStream()
        client._file_session.get = Mock(return_value=response)
        output = tmp_path / "feed.csv"
        output.write_bytes(b"previous")

        with pytest.raises(RequestFailure):
            download(client, str(output))

        assert output.read_bytes() == b"previous"
        assert [p.name for p in tmp_path.iterdir()] == ["feed.csv"]


class TestCallbackFileMetadata:
    """Callback file metadata (``/v3/files/callback/metadata``)."""

    def test_ok(self, client):
        body = {
            "format": "csv",
            "profile": "ngsiem",
            "query": "last_seen:3d is_stage2:true",
            "generated_at": "2026-10-29T10:00:00Z",
            "size_bytes": 1024,
            "row_count": 12,
        }
        headers = {
            "Content-Type": "application/json",
            "X-GreyNoise-Generated-At": "2026-10-29T10:00:00Z",
            "X-GreyNoise-Row-Count": "12",
        }
        client._file_session.get = Mock(return_value=_file_response(200, json.dumps(body).encode(), headers))

        result = client.callback_file_metadata(
            query="last_seen:3d is_stage2:true", integration="crowdstrike-ngsiem/3.1.0"
        )

        assert result == FileResult(status="ok", generated_at="2026-10-29T10:00:00Z", row_count=12)
        args, kwargs = client._file_session.get.call_args
        assert args == ("https://api.greynoise.io/v3/files/gnql/metadata",)
        assert kwargs["params"] == {
            "query": "last_seen:3d is_stage2:true",
            "source": "callback",
            "format": "csv",
            "profile": "ngsiem-callback",
        }
        assert kwargs["headers"]["X-GreyNoise-Integration"] == "crowdstrike-ngsiem/3.1.0"

    def test_building(self, client):
        headers = {"Content-Type": "application/json", "Retry-After": "30"}
        response = _file_response(202, json.dumps({"status": "building"}).encode(), headers)
        client._file_session.get = Mock(return_value=response)

        result = client.callback_file_metadata()

        assert result == FileResult(status="provisioning", retry_after=30)

    @pytest.mark.parametrize(
        "status_code, exception",
        [(400, RequestFailure), (403, RequestFailure), (429, RateLimitError), (503, RequestFailure)],
    )
    def test_error(self, client, status_code, exception):
        error = {"error": "nope"}
        response = _file_response(status_code, json.dumps(error).encode(), {"Content-Type": "application/json"})
        client._file_session.get = Mock(return_value=response)

        with pytest.raises(exception) as exc:
            client.callback_file_metadata()

        assert exc.value.args == (status_code, error)


class TestGNQLFileMetadata:
    """GNQL file metadata (``/v3/files/gnql/metadata``)."""

    def test_ok(self, client):
        body = {
            "status": "enabled",
            "query": "last_seen:1d",
            "generated_at": "2026-10-29T10:00:00Z",
            "row_count": 500,
            "total_count": 900,
            "truncated": True,
        }
        headers = {
            "Content-Type": "application/json",
            "X-GreyNoise-Generated-At": "2026-10-29T10:00:00Z",
            "X-GreyNoise-Row-Count": "500",
            "X-GreyNoise-Total-Count": "900",
            "X-GreyNoise-Truncated": "true",
            "X-GreyNoise-Feed-Status": "enabled",
        }
        client._file_session.get = Mock(return_value=_file_response(200, json.dumps(body).encode(), headers))

        result = client.gnql_file_metadata("last_seen:1d", limit=500, integration="crowdstrike-ngsiem/3.1.0")

        assert result == FileResult(
            status="ok",
            generated_at="2026-10-29T10:00:00Z",
            row_count=500,
            total_count=900,
            truncated=True,
            feed_status="enabled",
        )
        args, kwargs = client._file_session.get.call_args
        assert args == ("https://api.greynoise.io/v3/files/gnql/metadata",)
        assert kwargs["params"] == {"query": "last_seen:1d", "format": "csv", "profile": "ngsiem", "limit": 500}
        assert kwargs["headers"]["X-GreyNoise-Integration"] == "crowdstrike-ngsiem/3.1.0"

    def test_provisioning(self, client):
        headers = {"Content-Type": "application/json", "Retry-After": "60", "X-GreyNoise-Feed-Status": "provisioning"}
        response = _file_response(202, json.dumps({"status": "provisioning"}).encode(), headers)
        client._file_session.get = Mock(return_value=response)

        result = client.gnql_file_metadata("last_seen:1d")

        assert result == FileResult(status="provisioning", retry_after=60, feed_status="provisioning")

    @pytest.mark.parametrize(
        "status_code, exception",
        [(400, RequestFailure), (403, RequestFailure), (429, RateLimitError), (503, RequestFailure)],
    )
    def test_error(self, client, status_code, exception):
        error = {"error": "nope"}
        response = _file_response(status_code, json.dumps(error).encode(), {"Content-Type": "application/json"})
        client._file_session.get = Mock(return_value=response)

        with pytest.raises(exception) as exc:
            client.gnql_file_metadata("last_seen:1d")

        assert exc.value.args == (status_code, error)


class TestFileParams:
    """File download request parameters."""

    def test_limit(self, client):
        client._file_session.get = Mock(return_value=_file_response(202))

        client.gnql_file("last_seen:1d", io.BytesIO(), limit=500)

        assert client._file_session.get.call_args[1]["params"]["limit"] == 500

    @pytest.mark.parametrize(
        "request_file, kwargs, expected_profile",
        [
            (lambda c, **kw: c.gnql_file("last_seen:1d", io.BytesIO(), **kw), {}, "ngsiem"),
            (lambda c, **kw: c.gnql_file("last_seen:1d", io.BytesIO(), **kw), {"profile": "anomali"}, "anomali"),
            (lambda c, **kw: c.gnql_file_metadata("last_seen:1d", **kw), {}, "ngsiem"),
            (lambda c, **kw: c.gnql_file_metadata("last_seen:1d", **kw), {"profile": "anomali@2"}, "anomali@2"),
        ],
        ids=["file-default", "file-profile", "metadata-default", "metadata-versioned-profile"],
    )
    def test_gnql_profile(self, client, request_file, kwargs, expected_profile):
        client._file_session.get = Mock(return_value=_file_response(202))

        request_file(client, integration="anomali-threatstream/1.0", **kwargs)

        call_kwargs = client._file_session.get.call_args[1]
        assert call_kwargs["params"] == {"query": "last_seen:1d", "format": "csv", "profile": expected_profile}
        assert call_kwargs["headers"]["X-GreyNoise-Integration"] == "anomali-threatstream/1.0"

    @pytest.mark.parametrize(
        "request_file, kwargs, expected_profile",
        [
            (lambda c, **kw: c.callback_file(io.BytesIO(), **kw), {}, "ngsiem-callback"),
            (lambda c, **kw: c.callback_file(io.BytesIO(), **kw), {"profile": "anomali"}, "anomali"),
            (lambda c, **kw: c.callback_file_metadata(**kw), {}, "ngsiem-callback"),
            (lambda c, **kw: c.callback_file_metadata(**kw), {"profile": "anomali@2"}, "anomali@2"),
        ],
        ids=["file-default", "file-profile", "metadata-default", "metadata-versioned-profile"],
    )
    def test_callback_profile(self, client, request_file, kwargs, expected_profile):
        client._file_session.get = Mock(return_value=_file_response(202))

        request_file(client, integration="anomali-threatstream/1.0", **kwargs)

        call_kwargs = client._file_session.get.call_args[1]
        assert call_kwargs["params"] == {
            "query": "last_seen:7d",
            "source": "callback",
            "format": "csv",
            "profile": expected_profile,
        }
        assert call_kwargs["headers"]["X-GreyNoise-Integration"] == "anomali-threatstream/1.0"

    @pytest.mark.parametrize(
        "request_file, expected_params",
        [
            (
                lambda c: c.callback_file(io.BytesIO(), format="json"),
                {
                    "query": "last_seen:7d",
                    "source": "callback",
                    "format": "json",
                    "profile": "ngsiem-callback",
                },
            ),
            (
                lambda c: c.callback_file_metadata(format="json"),
                {
                    "query": "last_seen:7d",
                    "source": "callback",
                    "format": "json",
                    "profile": "ngsiem-callback",
                },
            ),
            (
                lambda c: c.gnql_file("last_seen:1d", io.BytesIO(), format="json"),
                {"query": "last_seen:1d", "format": "json", "profile": "ngsiem"},
            ),
            (
                lambda c: c.gnql_file_metadata("last_seen:1d", format="json"),
                {"query": "last_seen:1d", "format": "json", "profile": "ngsiem"},
            ),
        ],
        ids=["callback", "callback-metadata", "gnql", "gnql-metadata"],
    )
    def test_format(self, client, request_file, expected_params):
        client._file_session.get = Mock(return_value=_file_response(202))

        request_file(client)

        assert client._file_session.get.call_args[1]["params"] == expected_params

    def test_proxy(self, client):
        client.config.proxy = "http://proxy:3128"
        client._file_session.get = Mock(return_value=_file_response(202))

        client.callback_file(io.BytesIO(), query="last_seen:3d is_stage2:true")

        kwargs = client._file_session.get.call_args[1]
        assert kwargs["proxies"] == {"http": "http://proxy:3128", "https": "http://proxy:3128"}
        assert kwargs["params"]["query"] == "last_seen:3d is_stage2:true"

    def test_timeout(self, client):
        client._file_session.get = Mock(return_value=_file_response(202))

        client.gnql_file("last_seen:1d", io.BytesIO())
        assert client._file_session.get.call_args[1]["timeout"] == 120

        client.gnql_file("last_seen:1d", io.BytesIO(), timeout=(10, 300))
        assert client._file_session.get.call_args[1]["timeout"] == (10, 300)


class _FileServer(http.server.BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):
        _FileServer.hits.append(self.path)
        if self.path.startswith("/v3/files/gnql") and "source=callback" not in self.path:
            body = gzip.compress(b"source.ip\r\n198.51.100.42\r\n")
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif "source=callback" in self.path and "last_seen%3A1d" in self.path:
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(b"source.ip\r\n")
        else:
            body = json.dumps({"error": "retry later"}).encode()
            self.send_response(503)
            self.send_header("Retry-After", "60")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def file_server_client():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FileServer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _FileServer.hits = []
    client = GreyNoise(APIConfig(api_key="<api_key>", api_server="http://127.0.0.1:{}".format(server.server_port)))
    yield client
    client.close()
    server.shutdown()
    server.server_close()


class TestFilesOverHTTP:
    """File downloads against a local HTTP server, through the real session."""

    def test_gzip_is_decoded(self, file_server_client, tmp_path):
        output = tmp_path / "feed.csv"

        result = file_server_client.gnql_file("last_seen:1d", str(output))

        assert result.status == "ok"
        assert output.read_bytes() == b"source.ip\r\n198.51.100.42\r\n"

    def test_short_body_fails_without_writing(self, file_server_client, tmp_path):
        output = tmp_path / "feed.csv"

        with pytest.raises(RequestFailure):
            file_server_client.callback_file(str(output), query="last_seen:1d")

        assert list(tmp_path.iterdir()) == []

    def test_unavailable_is_not_retried(self, file_server_client, tmp_path):
        with pytest.raises(RequestFailure) as exc:
            file_server_client.callback_file(str(tmp_path / "feed.csv"))

        assert exc.value.args == (503, {"error": "retry later"})
        assert len(_FileServer.hits) == 1
