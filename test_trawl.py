import json
import os
import tempfile
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch, MagicMock

import pytest

from trawl import (
    RSSFeedSearcher,
    SearchMode,
    SearchResult,
    _sanitize_csv_field,
    _serialize_result,
    _strip_html,
    load_config,
    parse_since_date,
    send_slack,
    send_email,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def searcher():
    return RSSFeedSearcher(timeout=5, max_workers=2, quiet=True)


def _make_entry(title="Test Title", summary="Test summary", link="https://example.com/1",
                published="Mon, 01 Jan 2026 12:00:00 +0000", description=""):
    return SimpleNamespace(
        title=title, summary=summary, link=link,
        published=published, description=description,
    )


def _make_result(title="Test", link="https://example.com/1", published="2026-01-01",
                 summary="summary", feed_title="Feed", feed_url="https://feed.com/rss",
                 matched=None, expression="test", dt=None):
    return SearchResult(
        title=title, link=link, published=published, summary=summary,
        feed_title=feed_title, feed_url=feed_url,
        search_terms_matched=matched or ["test"],
        search_expression=expression,
        published_datetime=dt,
    )


# ---------------------------------------------------------------------------
# _strip_html
# ---------------------------------------------------------------------------

class TestStripHtml:
    def test_removes_tags(self):
        assert _strip_html("<p>Hello <b>world</b></p>") == "Hello world"

    def test_no_tags(self):
        assert _strip_html("plain text") == "plain text"

    def test_empty(self):
        assert _strip_html("") == ""

    def test_nested_tags(self):
        assert _strip_html("<div><span>text</span></div>") == "text"

    def test_self_closing(self):
        assert _strip_html("line<br/>break") == "linebreak"


# ---------------------------------------------------------------------------
# _sanitize_csv_field
# ---------------------------------------------------------------------------

class TestSanitizeCsvField:
    @pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "\t", "\r"])
    def test_dangerous_prefix_escaped(self, prefix):
        result = _sanitize_csv_field(f"{prefix}SUM(A1:A10)")
        assert result.startswith("'")

    def test_safe_value_unchanged(self):
        assert _sanitize_csv_field("Normal title") == "Normal title"

    def test_empty_string(self):
        assert _sanitize_csv_field("") == ""


# ---------------------------------------------------------------------------
# _serialize_result
# ---------------------------------------------------------------------------

class TestSerializeResult:
    def test_datetime_serialized_to_iso(self):
        dt = datetime(2026, 1, 15, 10, 30, 0)
        result = _make_result(dt=dt)
        serialized = _serialize_result(result)
        assert serialized["published_datetime"] == "2026-01-15T10:30:00"

    def test_none_datetime(self):
        result = _make_result(dt=None)
        serialized = _serialize_result(result)
        assert serialized["published_datetime"] is None

    def test_json_roundtrip(self):
        dt = datetime(2026, 6, 1, 0, 0, 0)
        result = _make_result(dt=dt)
        serialized = _serialize_result(result)
        # Should not raise
        output = json.dumps(serialized)
        parsed = json.loads(output)
        assert parsed["published_datetime"] == "2026-06-01T00:00:00"


# ---------------------------------------------------------------------------
# parse_since_date
# ---------------------------------------------------------------------------

class TestParseSinceDate:
    def test_days(self):
        result = parse_since_date("7d")
        assert result is not None
        assert (datetime.now() - result).days == 7

    def test_hours(self):
        result = parse_since_date("24h")
        assert result is not None
        delta = datetime.now() - result
        assert 23 <= delta.total_seconds() / 3600 <= 25

    def test_weeks(self):
        result = parse_since_date("2w")
        assert result is not None
        assert 13 <= (datetime.now() - result).days <= 15

    def test_months(self):
        result = parse_since_date("1m")
        assert result is not None
        assert 29 <= (datetime.now() - result).days <= 31

    def test_today(self):
        result = parse_since_date("today")
        assert result is not None
        assert result.hour == 0 and result.minute == 0

    def test_yesterday(self):
        result = parse_since_date("yesterday")
        expected = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=1)
        assert result is not None
        assert result.date() == expected.date()

    def test_absolute_date(self):
        result = parse_since_date("2026-01-15")
        assert result is not None
        assert result.year == 2026 and result.month == 1 and result.day == 15

    def test_empty(self):
        assert parse_since_date("") is None
        assert parse_since_date(None) is None

    def test_invalid(self):
        assert parse_since_date("not-a-date-xyz") is None


# ---------------------------------------------------------------------------
# URL validation (SSRF protection)
# ---------------------------------------------------------------------------

class TestValidateUrl:
    def test_valid_https(self, searcher):
        assert searcher._validate_url("https://example.com/feed") is True

    def test_valid_http(self, searcher):
        assert searcher._validate_url("http://example.com/feed") is True

    def test_blocks_file_scheme(self, searcher):
        assert searcher._validate_url("file:///etc/passwd") is False

    def test_blocks_ftp_scheme(self, searcher):
        assert searcher._validate_url("ftp://internal/data") is False

    def test_blocks_localhost(self, searcher):
        assert searcher._validate_url("http://localhost:8080/admin") is False

    def test_blocks_127(self, searcher):
        assert searcher._validate_url("http://127.0.0.1/secret") is False

    def test_blocks_metadata_ip(self, searcher):
        assert searcher._validate_url("http://169.254.169.254/latest/meta-data/") is False

    def test_blocks_10_network(self, searcher):
        assert searcher._validate_url("http://10.0.0.1/internal") is False

    def test_blocks_192_168(self, searcher):
        assert searcher._validate_url("http://192.168.1.1/admin") is False

    def test_blocks_172_16(self, searcher):
        assert searcher._validate_url("http://172.16.0.1/") is False

    def test_blocks_172_31(self, searcher):
        assert searcher._validate_url("http://172.31.255.255/") is False

    def test_allows_172_15(self, searcher):
        assert searcher._validate_url("http://172.15.0.1/") is True

    def test_allows_172_32(self, searcher):
        assert searcher._validate_url("http://172.32.0.1/") is True

    def test_empty_string(self, searcher):
        assert searcher._validate_url("") is False

    def test_garbage(self, searcher):
        assert searcher._validate_url("not a url") is False


# ---------------------------------------------------------------------------
# Term matching
# ---------------------------------------------------------------------------

class TestTermMatchesContent:
    def test_plain_match(self, searcher):
        assert searcher._term_matches_content("malware", "detected malware in system") is True

    def test_plain_no_match(self, searcher):
        assert searcher._term_matches_content("ransomware", "detected malware in system") is False

    def test_case_insensitive(self, searcher):
        assert searcher._term_matches_content("MALWARE", "detected malware in system") is True

    def test_regex_match(self, searcher):
        assert searcher._term_matches_content(r"CVE-\d{4}-\d+", "found CVE-2026-12345", regex_mode=True) is True

    def test_regex_no_match(self, searcher):
        assert searcher._term_matches_content(r"CVE-\d{4}-\d+", "no cves here", regex_mode=True) is False

    def test_invalid_regex_falls_back(self, searcher):
        # Invalid regex should fall back to plain text match
        assert searcher._term_matches_content("[invalid", "contains [invalid text", regex_mode=True) is True


# ---------------------------------------------------------------------------
# Date parsing
# ---------------------------------------------------------------------------

class TestParseDateString:
    def test_rfc2822(self, searcher):
        result = searcher._parse_date_string("Mon, 01 Jan 2026 12:00:00 +0000")
        assert result is not None
        assert result.year == 2026 and result.month == 1 and result.day == 1

    def test_iso_format(self, searcher):
        result = searcher._parse_date_string("2026-03-15")
        assert result is not None
        assert result.month == 3 and result.day == 15

    def test_empty(self, searcher):
        assert searcher._parse_date_string("") is None
        assert searcher._parse_date_string(None) is None


# ---------------------------------------------------------------------------
# Search in entry (all modes)
# ---------------------------------------------------------------------------

class TestSearchInEntry:
    def test_or_mode_single_match(self, searcher):
        entry = _make_entry(title="Ransomware attack detected")
        found, terms, expr = searcher._search_in_entry(entry, ["ransomware", "phishing"], SearchMode.OR)
        assert found is True
        assert "ransomware" in terms

    def test_or_mode_no_match(self, searcher):
        entry = _make_entry(title="Weather forecast today")
        found, terms, expr = searcher._search_in_entry(entry, ["ransomware", "malware"], SearchMode.OR)
        assert found is False

    def test_and_mode_all_present(self, searcher):
        entry = _make_entry(title="Ransomware malware detected")
        found, terms, expr = searcher._search_in_entry(entry, ["ransomware", "malware"], SearchMode.AND)
        assert found is True
        assert len(terms) == 2

    def test_and_mode_partial(self, searcher):
        entry = _make_entry(title="Ransomware detected")
        found, terms, expr = searcher._search_in_entry(entry, ["ransomware", "malware"], SearchMode.AND)
        assert found is False

    def test_exact_mode_match(self, searcher):
        entry = _make_entry(title="Advanced persistent threat detected")
        found, terms, expr = searcher._search_in_entry(entry, ["advanced", "persistent", "threat"], SearchMode.EXACT)
        assert found is True

    def test_exact_mode_no_match(self, searcher):
        entry = _make_entry(title="Advanced threat persistent")
        found, terms, expr = searcher._search_in_entry(entry, ["advanced", "persistent", "threat"], SearchMode.EXACT)
        assert found is False

    def test_boolean_mode(self, searcher):
        entry = _make_entry(title="Ransomware attack on hospital")
        found, terms, expr = searcher._search_in_entry(
            entry, "(ransomware OR malware) AND attack", SearchMode.BOOLEAN
        )
        assert found is True

    def test_boolean_mode_not(self, searcher):
        entry = _make_entry(title="Ransomware test simulation")
        found, terms, expr = searcher._search_in_entry(
            entry, "ransomware AND NOT test", SearchMode.BOOLEAN
        )
        assert found is False

    def test_string_input(self, searcher):
        entry = _make_entry(title="Malware detected")
        found, terms, expr = searcher._search_in_entry(entry, "malware", SearchMode.OR)
        assert found is True

    def test_searches_summary(self, searcher):
        entry = _make_entry(title="News update", summary="Ransomware gang strikes again")
        found, terms, expr = searcher._search_in_entry(entry, ["ransomware"], SearchMode.OR)
        assert found is True

    def test_searches_description(self, searcher):
        entry = _make_entry(title="News", summary="update", description="Critical malware found")
        found, terms, expr = searcher._search_in_entry(entry, ["malware"], SearchMode.OR)
        assert found is True


# ---------------------------------------------------------------------------
# Boolean expression evaluation
# ---------------------------------------------------------------------------

class TestBooleanExpression:
    def test_simple_or(self, searcher):
        result, terms = searcher._evaluate_boolean_expression(
            "malware OR ransomware", "malware detected"
        )
        assert result is True

    def test_simple_and(self, searcher):
        result, terms = searcher._evaluate_boolean_expression(
            "malware AND attack", "malware attack detected"
        )
        assert result is True

    def test_and_fails(self, searcher):
        result, terms = searcher._evaluate_boolean_expression(
            "malware AND ransomware", "malware detected"
        )
        assert result is False

    def test_parentheses(self, searcher):
        result, terms = searcher._evaluate_boolean_expression(
            "(malware OR ransomware) AND attack", "ransomware attack"
        )
        assert result is True

    def test_nested_parentheses(self, searcher):
        result, terms = searcher._evaluate_boolean_expression(
            "(CVE AND critical) OR (0-day AND exploit)", "0-day exploit found"
        )
        assert result is True

    def test_not_operator(self, searcher):
        result, terms = searcher._evaluate_boolean_expression(
            "malware AND NOT test", "malware production incident"
        )
        assert result is True

    def test_not_operator_blocks(self, searcher):
        result, terms = searcher._evaluate_boolean_expression(
            "malware AND NOT test", "malware test environment"
        )
        assert result is False


# ---------------------------------------------------------------------------
# Format results
# ---------------------------------------------------------------------------

class TestFormatResults:
    def test_empty_results(self, searcher):
        assert searcher.format_results([]) == "No results found."

    def test_text_format(self, searcher):
        results = [_make_result(title="APT Attack")]
        output = searcher.format_results(results, "text")
        assert "APT Attack" in output
        assert "Search Results" in output

    def test_json_format(self, searcher):
        dt = datetime(2026, 1, 1, 12, 0, 0)
        results = [_make_result(title="APT Attack", dt=dt)]
        output = searcher.format_results(results, "json")
        parsed = json.loads(output)
        assert len(parsed) == 1
        assert parsed[0]["title"] == "APT Attack"
        assert parsed[0]["published_datetime"] == "2026-01-01T12:00:00"

    def test_csv_format(self, searcher):
        results = [_make_result(title="APT Attack")]
        output = searcher.format_results(results, "csv")
        assert "Title,Link,Published,Feed,Matched Terms" in output
        assert "APT Attack" in output

    def test_csv_injection_prevented(self, searcher):
        results = [_make_result(title="=SUM(A1:A10)")]
        output = searcher.format_results(results, "csv")
        # The dangerous = should be prefixed with '
        assert "'=SUM(A1:A10)" in output

    def test_text_summary_truncated(self, searcher):
        results = [_make_result(summary="x" * 300)]
        output = searcher.format_results(results, "text")
        assert "..." in output

    def test_html_stripped_in_summary(self, searcher):
        # HTML is stripped at search time, not format time, but let's verify
        # a result with clean summary renders cleanly
        results = [_make_result(summary="Clean text no tags")]
        output = searcher.format_results(results, "text")
        assert "<" not in output.split("📝")[-1]


# ---------------------------------------------------------------------------
# search_feeds with mocked network
# ---------------------------------------------------------------------------

class TestSearchFeeds:
    def _mock_feed(self, entries):
        feed = MagicMock()
        feed.feed.title = "Mock Feed"
        feed.entries = [_make_entry(**e) for e in entries]
        feed.bozo = False
        return feed

    @patch.object(RSSFeedSearcher, '_fetch_feed_content')
    def test_basic_search(self, mock_fetch, searcher):
        xml = b"""<?xml version="1.0"?>
        <rss version="2.0">
        <channel><title>Mock</title>
        <item><title>Ransomware attack</title>
        <link>https://example.com/1</link>
        <description>A ransomware incident</description>
        <pubDate>Mon, 01 Jan 2026 12:00:00 +0000</pubDate></item>
        <item><title>Weather report</title>
        <link>https://example.com/2</link>
        <description>Sunny day</description>
        <pubDate>Mon, 01 Jan 2026 11:00:00 +0000</pubDate></item>
        </channel></rss>"""
        mock_fetch.return_value = xml

        results = searcher.search_feeds(
            ["ransomware"],
            feed_urls=["https://example.com/feed"],
            search_mode=SearchMode.OR,
        )
        assert len(results) == 1
        assert "ransomware" in results[0].search_terms_matched

    @patch.object(RSSFeedSearcher, '_fetch_feed_content')
    def test_max_results_limit(self, mock_fetch, searcher):
        xml = b"""<?xml version="1.0"?>
        <rss version="2.0">
        <channel><title>Mock</title>
        <item><title>Malware one</title><link>https://example.com/1</link>
        <description>malware</description><pubDate>Mon, 01 Jan 2026 12:00:00 +0000</pubDate></item>
        <item><title>Malware two</title><link>https://example.com/2</link>
        <description>malware</description><pubDate>Mon, 01 Jan 2026 11:00:00 +0000</pubDate></item>
        <item><title>Malware three</title><link>https://example.com/3</link>
        <description>malware</description><pubDate>Mon, 01 Jan 2026 10:00:00 +0000</pubDate></item>
        </channel></rss>"""
        mock_fetch.return_value = xml

        results = searcher.search_feeds(
            ["malware"],
            feed_urls=["https://example.com/feed"],
            max_results=2,
        )
        assert len(results) == 2

    @patch.object(RSSFeedSearcher, '_fetch_feed_content')
    def test_max_per_feed_limit(self, mock_fetch, searcher):
        xml = b"""<?xml version="1.0"?>
        <rss version="2.0">
        <channel><title>Mock</title>
        <item><title>Malware one</title><link>https://example.com/1</link>
        <description>malware</description><pubDate>Mon, 01 Jan 2026 12:00:00 +0000</pubDate></item>
        <item><title>Malware two</title><link>https://example.com/2</link>
        <description>malware</description><pubDate>Mon, 01 Jan 2026 11:00:00 +0000</pubDate></item>
        </channel></rss>"""
        mock_fetch.return_value = xml

        results = searcher.search_feeds(
            ["malware"],
            feed_urls=["https://example.com/feed"],
            max_results_per_feed=1,
        )
        assert len(results) == 1

    @patch.object(RSSFeedSearcher, '_fetch_feed_content')
    def test_since_date_filter(self, mock_fetch, searcher):
        xml = b"""<?xml version="1.0"?>
        <rss version="2.0">
        <channel><title>Mock</title>
        <item><title>New malware</title><link>https://example.com/1</link>
        <description>malware</description><pubDate>Mon, 20 Jan 2026 12:00:00 +0000</pubDate></item>
        <item><title>Old malware</title><link>https://example.com/2</link>
        <description>malware</description><pubDate>Mon, 01 Jan 2025 12:00:00 +0000</pubDate></item>
        </channel></rss>"""
        mock_fetch.return_value = xml

        results = searcher.search_feeds(
            ["malware"],
            feed_urls=["https://example.com/feed"],
            since_date=datetime(2026, 1, 1),
        )
        assert len(results) == 1
        assert results[0].title == "New malware"

    @patch.object(RSSFeedSearcher, '_fetch_feed_content')
    def test_deduplication(self, mock_fetch, searcher):
        xml = b"""<?xml version="1.0"?>
        <rss version="2.0">
        <channel><title>Mock</title>
        <item><title>Same article</title><link>https://example.com/same</link>
        <description>malware</description><pubDate>Mon, 01 Jan 2026 12:00:00 +0000</pubDate></item>
        </channel></rss>"""
        mock_fetch.return_value = xml

        results = searcher.search_feeds(
            ["malware"],
            feed_urls=["https://example.com/feed1", "https://example.com/feed2"],
        )
        assert len(results) == 1

    @patch.object(RSSFeedSearcher, '_fetch_feed_content')
    def test_results_sorted_newest_first(self, mock_fetch, searcher):
        xml = b"""<?xml version="1.0"?>
        <rss version="2.0">
        <channel><title>Mock</title>
        <item><title>Older</title><link>https://example.com/1</link>
        <description>malware</description><pubDate>Mon, 01 Jan 2026 08:00:00 +0000</pubDate></item>
        <item><title>Newer</title><link>https://example.com/2</link>
        <description>malware</description><pubDate>Thu, 15 Jan 2026 12:00:00 +0000</pubDate></item>
        </channel></rss>"""
        mock_fetch.return_value = xml

        results = searcher.search_feeds(
            ["malware"],
            feed_urls=["https://example.com/feed"],
        )
        assert results[0].title == "Newer"
        assert results[1].title == "Older"

    @patch.object(RSSFeedSearcher, '_fetch_feed_content')
    def test_html_stripped_from_summary(self, mock_fetch, searcher):
        xml = b"""<?xml version="1.0"?>
        <rss version="2.0">
        <channel><title>Mock</title>
        <item><title>Test</title><link>https://example.com/1</link>
        <description>&lt;p&gt;Malware &lt;b&gt;detected&lt;/b&gt;&lt;/p&gt;</description>
        <pubDate>Mon, 01 Jan 2026 12:00:00 +0000</pubDate></item>
        </channel></rss>"""
        mock_fetch.return_value = xml

        results = searcher.search_feeds(
            ["malware"],
            feed_urls=["https://example.com/feed"],
        )
        assert len(results) == 1
        assert "<" not in results[0].summary

    @patch.object(RSSFeedSearcher, '_fetch_feed_content')
    def test_invalid_feed_urls_filtered(self, mock_fetch, searcher):
        mock_fetch.return_value = b"""<?xml version="1.0"?>
        <rss version="2.0"><channel><title>Mock</title></channel></rss>"""

        results = searcher.search_feeds(
            ["test"],
            feed_urls=["https://valid.com/feed", "not-a-url", "ftp://bad/feed"],
        )
        # Should only attempt the valid URL
        assert mock_fetch.call_count == 1

    @patch.object(RSSFeedSearcher, '_fetch_feed_content', side_effect=Exception("Network error"))
    def test_network_error_handled(self, mock_fetch, searcher):
        results = searcher.search_feeds(
            ["malware"],
            feed_urls=["https://example.com/feed"],
        )
        assert results == []


# ---------------------------------------------------------------------------
# Caching
# ---------------------------------------------------------------------------

class TestCaching:
    @patch.object(RSSFeedSearcher, '_fetch_feed_content')
    def test_cache_hit(self, mock_fetch, searcher):
        xml = b"""<?xml version="1.0"?>
        <rss version="2.0">
        <channel><title>Mock</title>
        <item><title>Test</title><link>https://example.com/1</link>
        <description>malware</description><pubDate>Mon, 01 Jan 2026 12:00:00 +0000</pubDate></item>
        </channel></rss>"""
        mock_fetch.return_value = xml

        # First call populates cache
        searcher.search_feeds(["malware"], feed_urls=["https://example.com/feed"])
        # Second call should use cache
        searcher.search_feeds(["malware"], feed_urls=["https://example.com/feed"])

        assert mock_fetch.call_count == 1

    @patch.object(RSSFeedSearcher, '_fetch_feed_content')
    def test_cache_disabled(self, mock_fetch):
        searcher = RSSFeedSearcher(quiet=True, cache_enabled=False)
        xml = b"""<?xml version="1.0"?>
        <rss version="2.0">
        <channel><title>Mock</title>
        <item><title>Test</title><link>https://example.com/1</link>
        <description>malware</description><pubDate>Mon, 01 Jan 2026 12:00:00 +0000</pubDate></item>
        </channel></rss>"""
        mock_fetch.return_value = xml

        searcher.search_feeds(["malware"], feed_urls=["https://example.com/feed"])
        searcher.search_feeds(["malware"], feed_urls=["https://example.com/feed"])

        assert mock_fetch.call_count == 2


# ---------------------------------------------------------------------------
# list_feeds
# ---------------------------------------------------------------------------

class TestListFeeds:
    def test_custom_feeds(self, searcher):
        output = searcher.list_feeds(["https://a.com/rss", "https://b.com/rss"])
        assert "(2)" in output
        assert "a.com" in output


# ---------------------------------------------------------------------------
# load_config
# ---------------------------------------------------------------------------

class TestLoadConfig:
    def test_valid_config(self):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump({"feeds": ["https://example.com/feed"], "timeout": 60}, f)
            f.flush()
            config = load_config(f.name)
        os.unlink(f.name)
        assert config["feeds"] == ["https://example.com/feed"]
        assert config["timeout"] == 60

    def test_missing_file(self):
        assert load_config("/nonexistent/config.json") == {}

    def test_invalid_json(self):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            f.write("not json{{{")
            f.flush()
            config = load_config(f.name)
        os.unlink(f.name)
        assert config == {}


# ---------------------------------------------------------------------------
# save_results
# ---------------------------------------------------------------------------

class TestSaveResults:
    def test_save_json(self, searcher):
        results = [_make_result(dt=datetime(2026, 1, 1))]
        with tempfile.NamedTemporaryFile(suffix='.json', delete=False) as f:
            path = f.name
        searcher.save_results(results, path, 'json')
        with open(path) as f:
            parsed = json.load(f)
        os.unlink(path)
        assert len(parsed) == 1

    def test_save_csv(self, searcher):
        results = [_make_result()]
        with tempfile.NamedTemporaryFile(suffix='.csv', delete=False) as f:
            path = f.name
        searcher.save_results(results, path, 'csv')
        with open(path) as f:
            content = f.read()
        os.unlink(path)
        assert "Title" in content


# ---------------------------------------------------------------------------
# send_slack
# ---------------------------------------------------------------------------

class TestSendSlack:
    @patch('trawl.requests.post')
    def test_sends_payload(self, mock_post):
        mock_post.return_value = MagicMock(status_code=200)
        send_slack({"webhook_url": "https://hooks.slack.com/test"}, "hello")
        mock_post.assert_called_once_with(
            "https://hooks.slack.com/test",
            json={"text": "hello"},
            timeout=30,
        )

    @patch('trawl.requests.post')
    def test_chunks_long_messages(self, mock_post):
        mock_post.return_value = MagicMock(status_code=200)
        long_msg = "x" * 9000  # should produce 3 chunks (4000+4000+1000)
        send_slack({"webhook_url": "https://hooks.slack.com/test"}, long_msg)
        assert mock_post.call_count == 3

    @patch('trawl.requests.post')
    def test_error_on_non_200(self, mock_post):
        mock_post.return_value = MagicMock(status_code=403, text="invalid_token")
        with pytest.raises(RuntimeError, match="403"):
            send_slack({"webhook_url": "https://hooks.slack.com/test"}, "hello")

    def test_missing_webhook_url(self):
        with pytest.raises(ValueError, match="webhook_url"):
            send_slack({}, "hello")


# ---------------------------------------------------------------------------
# send_email
# ---------------------------------------------------------------------------

class TestSendEmail:
    @patch('trawl.smtplib.SMTP')
    def test_sends_email_starttls(self, mock_smtp_cls):
        mock_server = mock_smtp_cls.return_value

        cfg = {
            "smtp_host": "smtp.test.com",
            "smtp_port": 587,
            "smtp_user": "user@test.com",
            "smtp_password": "pass",
            "from_addr": "user@test.com",
            "to_addrs": ["recip@test.com"],
        }
        send_email(cfg, "Subject", "Body")

        mock_smtp_cls.assert_called_once_with("smtp.test.com", 587)
        mock_server.starttls.assert_called_once()
        mock_server.login.assert_called_once_with("user@test.com", "pass")
        mock_server.sendmail.assert_called_once()
        args = mock_server.sendmail.call_args
        assert args[0][0] == "user@test.com"
        assert args[0][1] == ["recip@test.com"]

    @patch('trawl.smtplib.SMTP_SSL')
    def test_sends_email_ssl(self, mock_smtp_ssl_cls):
        mock_server = mock_smtp_ssl_cls.return_value

        cfg = {
            "smtp_host": "smtp.test.com",
            "smtp_port": 465,
            "smtp_user": "user@test.com",
            "smtp_password": "pass",
            "from_addr": "user@test.com",
            "to_addrs": ["recip@test.com"],
        }
        send_email(cfg, "Subject", "Body")

        mock_smtp_ssl_cls.assert_called_once_with("smtp.test.com", 465)
        mock_server.starttls.assert_not_called()
        mock_server.login.assert_called_once_with("user@test.com", "pass")
        mock_server.sendmail.assert_called_once()

    @patch('trawl.smtplib.SMTP')
    def test_skips_login_without_credentials(self, mock_smtp_cls):
        mock_server = mock_smtp_cls.return_value

        cfg = {
            "smtp_host": "smtp.test.com",
            "smtp_port": 587,
            "from_addr": "user@test.com",
            "to_addrs": ["recip@test.com"],
        }
        send_email(cfg, "Subject", "Body")
        mock_server.login.assert_not_called()

    def test_missing_config_keys(self):
        with pytest.raises(ValueError, match="smtp_host"):
            send_email({}, "Subject", "Body")

    def test_missing_partial_keys(self):
        with pytest.raises(ValueError, match="to_addrs"):
            send_email({"smtp_host": "h", "smtp_port": 587, "from_addr": "a@b"}, "S", "B")


# ---------------------------------------------------------------------------
# --notify main() integration
# ---------------------------------------------------------------------------

class TestNotifyMainFlow:
    @patch('trawl.send_slack')
    @patch.object(RSSFeedSearcher, '_fetch_feed_content')
    def test_notify_slack_suppresses_stdout(self, mock_fetch, mock_send, capsys):
        xml = b"""<?xml version="1.0"?>
        <rss version="2.0">
        <channel><title>Mock</title>
        <item><title>Ransomware hit</title>
        <link>https://example.com/1</link>
        <description>A ransomware incident</description>
        <pubDate>Mon, 01 Jan 2026 12:00:00 +0000</pubDate></item>
        </channel></rss>"""
        mock_fetch.return_value = xml

        with patch('sys.argv', ['trawl.py', 'ransomware', '--notify', 'slack',
                                '-f', 'https://example.com/feed', '-q']):
            from trawl import main
            main()

        captured = capsys.readouterr()
        assert captured.out == ""  # stdout suppressed
        mock_send.assert_called_once()

    @patch('trawl.send_email')
    @patch.object(RSSFeedSearcher, '_fetch_feed_content')
    def test_notify_email_suppresses_stdout(self, mock_fetch, mock_send, capsys):
        xml = b"""<?xml version="1.0"?>
        <rss version="2.0">
        <channel><title>Mock</title>
        <item><title>Malware alert</title>
        <link>https://example.com/1</link>
        <description>malware found</description>
        <pubDate>Mon, 01 Jan 2026 12:00:00 +0000</pubDate></item>
        </channel></rss>"""
        mock_fetch.return_value = xml

        with patch('sys.argv', ['trawl.py', 'malware', '--notify', 'email',
                                '-f', 'https://example.com/feed', '-q']):
            from trawl import main
            main()

        captured = capsys.readouterr()
        assert captured.out == ""
        mock_send.assert_called_once()
