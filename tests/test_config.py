"""Phase 1 tests: configuration safety."""
import ipaddress

import config


def allowed(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return any(ip in net for net in config.ALLOWED_NETWORKS)


def test_lab_addresses_are_inside_allowed_networks():
    for address in ("127.0.0.1", "10.0.0.5", "172.16.1.1", "192.168.56.101"):
        assert allowed(address), address


def test_public_and_special_addresses_are_outside():
    for address in ("8.8.8.8", "172.32.0.1", "192.169.0.1", "169.254.169.254",
                    "0.0.0.0", "2001:4860:4860::8888", "::1", "fd00::5"):
        assert not allowed(address), address


def test_defaults():
    assert config.load_settings({}) == config.Settings()


def test_bad_values_fall_back_and_extremes_are_clamped():
    s = config.load_settings({"CONNECT_TIMEOUT": "abc", "HTTP_TIMEOUT": "nan",
                              "MAX_WORKERS": "100000", "MAX_PORTS": "-5",
                              "LOG_LEVEL": "loud"})
    assert (s.connect_timeout, s.http_timeout) == (1.0, 10.0)
    assert (s.max_workers, s.max_ports, s.log_level) == (100, 1, "INFO")


def test_api_key_not_exposed_in_repr():
    settings = config.load_settings({"NVD_API_KEY": "dummy-test-value"})
    assert "dummy-test-value" not in repr(settings)
