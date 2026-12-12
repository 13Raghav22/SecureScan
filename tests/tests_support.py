"""Small helpers shared by tests."""
import requests


class FakeSession:
    """Stands in for the network: every NVD query returns an empty result."""

    def get(self, url, **kwargs):
        response = requests.Response()
        response.status_code = 200
        response._content = b'{"vulnerabilities": []}'
        return response


class FakeReply:
    """A minimal stand-in for requests.Response used by the reputation tests."""

    def __init__(self, status=200, body=b"{}", headers=None):
        self.status_code = status
        self.headers = headers or {}
        self._body = body if isinstance(body, bytes) else body.encode()
        self.closed = False

    def iter_content(self, size):
        for i in range(0, len(self._body), size):
            yield self._body[i:i + size]

    def close(self):
        self.closed = True


class RecordingSession:
    """Records every outgoing call. `script` maps a URL fragment to a reply,
    an exception to raise, or a callable."""

    def __init__(self, script=None, default=None):
        self.calls, self.script = [], script or {}
        self.default = default if default is not None else FakeReply(404)

    def request(self, method, url, **kwargs):
        self.calls.append({"method": method, "url": url, **kwargs})
        for fragment, outcome in self.script.items():
            if fragment in url:
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome() if callable(outcome) else outcome
        if isinstance(self.default, BaseException):
            raise self.default
        return self.default


def vt_body(malicious=0, suspicious=0, harmless=60, undetected=10):
    import json
    return json.dumps({"data": {"attributes": {
        "last_analysis_stats": {"malicious": malicious, "suspicious": suspicious,
                                "harmless": harmless, "undetected": undetected,
                                "timeout": 0},
        "last_analysis_date": 1760000000}}})
