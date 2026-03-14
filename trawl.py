import argparse
import csv
import email.utils
import io
import json
import os
import logging
import re
import smtplib
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from email.mime.text import MIMEText
from enum import Enum
from typing import Dict, List, Optional, Set, Tuple, Union
from urllib.parse import urlparse

import feedparser
import requests

# Try to import dateutil for advanced date parsing, fallback to basic parsing
try:
    from dateutil import parser as date_parser
    HAS_DATEUTIL = True
except ImportError:
    HAS_DATEUTIL = False

USER_AGENT = "Trawl/1.0"


def _strip_html(text: str) -> str:
    """Strip HTML tags from text"""
    return re.sub(r'<[^>]+>', '', text)


def _sanitize_csv_field(value: str) -> str:
    """Prevent CSV injection by escaping fields that start with formula characters"""
    if value and value[0] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + value
    return value


def _validate_regex(pattern: str, timeout_chars: int = 1000) -> bool:
    """Validate that a regex pattern is safe (not vulnerable to ReDoS)"""
    try:
        compiled = re.compile(pattern)
        # Test against a moderate string to catch catastrophic backtracking
        re.search(compiled, 'a' * min(timeout_chars, 100))
        return True
    except re.error:
        return False


def parse_since_date(since_str: str) -> Optional[datetime]:
    """Parse --since parameter which can be relative or absolute date"""
    if not since_str:
        return None

    since_str = since_str.lower().strip()

    try:
        # Handle common shortcuts first (before suffix checks to avoid false matches)
        if since_str in ['today']:
            return datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)

        elif since_str in ['yesterday']:
            return datetime.now().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=1)

        elif since_str in ['this week', 'week']:
            today = datetime.now()
            return today - timedelta(days=today.weekday())

        elif since_str in ['this month', 'month']:
            today = datetime.now()
            return today.replace(day=1, hour=0, minute=0, second=0, microsecond=0)

        # Handle relative dates
        elif since_str.endswith('d') or since_str.endswith('days'):
            days = int(since_str.replace('days', '').replace('d', ''))
            return datetime.now() - timedelta(days=days)

        elif since_str.endswith('h') or since_str.endswith('hours'):
            hours = int(since_str.replace('hours', '').replace('h', ''))
            return datetime.now() - timedelta(hours=hours)

        elif since_str.endswith('w') or since_str.endswith('weeks'):
            weeks = int(since_str.replace('weeks', '').replace('w', ''))
            return datetime.now() - timedelta(weeks=weeks)

        elif since_str.endswith('m') or since_str.endswith('months'):
            months = int(since_str.replace('months', '').replace('m', ''))
            return datetime.now() - timedelta(days=months * 30)  # Approximate

        # Try to parse as absolute date
        else:
            if HAS_DATEUTIL:
                return date_parser.parse(since_str, fuzzy=True)
            else:
                formats = [
                    '%Y-%m-%d',
                    '%m/%d/%Y',
                    '%d/%m/%Y',
                    '%Y-%m-%d %H:%M:%S',
                ]
                for fmt in formats:
                    try:
                        return datetime.strptime(since_str, fmt)
                    except ValueError:
                        continue
                raise ValueError("Could not parse date format. Try YYYY-MM-DD format.")

    except Exception as e:
        logging.getLogger('RSSFeedSearcher').error(f"Failed to parse --since date '{since_str}': {e}")
        if not HAS_DATEUTIL:
            logging.getLogger('RSSFeedSearcher').info(
                "For better date parsing, install python-dateutil: pip install python-dateutil"
            )
        return None


def send_slack(config: dict, message: str) -> None:
    """Send a message to Slack via incoming webhook.

    Args:
        config: dict with 'webhook_url' key.
        message: The text to post.
    """
    webhook_url = config.get('webhook_url')
    if not webhook_url:
        raise ValueError("Slack config missing 'webhook_url'")

    # Slack renders poorly over ~4K chars; chunk if needed
    max_chunk = 4000
    chunks = [message[i:i + max_chunk] for i in range(0, len(message), max_chunk)]

    for chunk in chunks:
        resp = requests.post(webhook_url, json={"text": chunk}, timeout=30)
        if resp.status_code != 200:
            raise RuntimeError(f"Slack webhook returned {resp.status_code}: {resp.text}")


def send_email(config: dict, subject: str, body: str) -> None:
    """Send an email via SMTP.

    Args:
        config: dict with keys smtp_host, smtp_port, smtp_user, smtp_password,
                from_addr, to_addrs.
        subject: Email subject line.
        body: Email body text.
    """
    required = ('smtp_host', 'smtp_port', 'from_addr', 'to_addrs')
    missing = [k for k in required if k not in config]
    if missing:
        raise ValueError(f"Email config missing keys: {', '.join(missing)}")

    msg = MIMEText(body)
    msg['Subject'] = subject
    msg['From'] = config['from_addr']
    msg['To'] = ', '.join(config['to_addrs']) if isinstance(config['to_addrs'], list) else config['to_addrs']

    port = config['smtp_port']
    if port == 465:
        server = smtplib.SMTP_SSL(config['smtp_host'], port)
    else:
        server = smtplib.SMTP(config['smtp_host'], port)
        server.starttls()

    with server:
        if config.get('smtp_user') and config.get('smtp_password'):
            server.login(config['smtp_user'], config['smtp_password'])
        server.sendmail(config['from_addr'], config['to_addrs'], msg.as_string())


class SearchMode(Enum):
    """Search mode enumeration"""
    OR = "or"
    AND = "and"
    EXACT = "exact"
    BOOLEAN = "boolean"


@dataclass
class SearchResult:
    """Data class to represent a search result"""
    title: str
    link: str
    published: str
    summary: str
    feed_title: str
    feed_url: str
    search_terms_matched: List[str]
    search_expression: str
    published_datetime: Optional[datetime] = None


def _serialize_result(result: SearchResult) -> Dict:
    """Convert SearchResult to a JSON-serializable dict"""
    d = asdict(result)
    if d.get('published_datetime') is not None:
        d['published_datetime'] = d['published_datetime'].isoformat()
    else:
        d['published_datetime'] = None
    return d


class RSSFeedSearcher:
    """Enhanced RSS feed searcher with error handling, concurrency, and better output"""

    def __init__(self, timeout: int = 30, max_workers: int = 10,
                 cache_enabled: bool = True, retries: int = 1, quiet: bool = False):
        self.timeout = timeout
        self.max_workers = max_workers
        self.cache_enabled = cache_enabled
        self.retries = retries
        self.quiet = quiet
        self.feed_cache = {}
        self.logger = self._setup_logging()
        self._progress_lock = threading.Lock()
        self._feeds_completed = 0
        self._feeds_total = 0

        # Default feeds (loaded from config.json; empty if no config provided)
        self.default_feeds = []

    def _setup_logging(self) -> logging.Logger:
        """Setup logging configuration"""
        logger = logging.getLogger('RSSFeedSearcher')
        logger.setLevel(logging.INFO)

        if not logger.handlers:
            handler = logging.StreamHandler(sys.stderr)
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            handler.setFormatter(formatter)
            logger.addHandler(handler)

        return logger

    def _validate_url(self, url: str) -> bool:
        """Validate URL format and block non-HTTP schemes and private/internal addresses"""
        try:
            result = urlparse(url)
            if result.scheme not in ('http', 'https'):
                return False
            if not result.netloc:
                return False
            # Block requests to private/internal networks
            hostname = result.hostname or ''
            is_private_172 = False
            if hostname.startswith('172.'):
                try:
                    is_private_172 = 16 <= int(hostname.split('.')[1]) <= 31
                except (IndexError, ValueError):
                    pass
            blocked = (
                hostname in ('localhost', '127.0.0.1', '::1', '0.0.0.0')
                or hostname.startswith('10.')
                or hostname.startswith('192.168.')
                or hostname.startswith('169.254.')
                or is_private_172
            )
            if blocked:
                self.logger.warning(f"Blocked request to private/internal address: {url}")
                return False
            return True
        except Exception:
            return False

    def _fetch_feed_content(self, feed_url: str) -> Optional[bytes]:
        """Fetch feed content using requests with timeout and retry"""
        for attempt in range(self.retries + 1):
            try:
                response = requests.get(
                    feed_url,
                    timeout=self.timeout,
                    headers={'User-Agent': USER_AGENT},
                    verify=True,
                    allow_redirects=True,
                )
                response.raise_for_status()
                return response.content
            except requests.RequestException as e:
                if attempt < self.retries:
                    self.logger.debug(f"Retry {attempt + 1}/{self.retries} for {feed_url}: {e}")
                    time.sleep(1)
                else:
                    raise
        return None

    def _parse_single_feed(self, feed_url: str) -> Optional[feedparser.FeedParserDict]:
        """Parse a single RSS feed with error handling and retry"""
        try:
            if not self._validate_url(feed_url):
                self.logger.error(f"Invalid URL format: {feed_url}")
                return None

            # Check cache first
            if self.cache_enabled and feed_url in self.feed_cache:
                cache_time, cached_feed = self.feed_cache[feed_url]
                if time.time() - cache_time < 300:  # 5 minutes cache
                    self.logger.debug(f"Using cached feed for {feed_url}")
                    return cached_feed

            if not self.quiet:
                self.logger.info(f"Fetching feed: {feed_url}")

            content = self._fetch_feed_content(feed_url)
            if content is None:
                return None

            feed = feedparser.parse(content)

            if feed.bozo:
                self.logger.warning(f"Feed parsing issue for {feed_url}: {feed.bozo_exception}")
                if not feed.entries:
                    return None

            # Cache the feed
            if self.cache_enabled:
                self.feed_cache[feed_url] = (time.time(), feed)

            self.logger.debug(
                f"Successfully parsed feed: {getattr(feed.feed, 'title', 'Unknown')} "
                f"({len(feed.entries)} entries)"
            )
            return feed

        except Exception as e:
            self.logger.error(f"Failed to parse feed {feed_url}: {str(e)}")
            return None
        finally:
            with self._progress_lock:
                self._feeds_completed += 1
                if not self.quiet and self._feeds_total > 0:
                    print(
                        f"\r[{self._feeds_completed}/{self._feeds_total} feeds fetched]",
                        end='', file=sys.stderr, flush=True,
                    )

    def _evaluate_boolean_expression(self, expression: str, content: str,
                                     regex_mode: bool = False) -> Tuple[bool, List[str]]:
        """Evaluate boolean expression against content"""
        matched_terms = []

        # Handle parentheses by evaluating inner expressions first
        while '(' in expression:
            start = expression.rfind('(')
            end = expression.find(')', start)
            if end == -1:
                break

            inner_expr = expression[start+1:end]
            inner_result, inner_matched = self._evaluate_simple_expression(inner_expr, content, regex_mode)
            matched_terms.extend(inner_matched)

            expression = expression[:start] + str(inner_result) + expression[end+1:]

        result, final_matched = self._evaluate_simple_expression(expression, content, regex_mode)
        matched_terms.extend(final_matched)

        return result, list(set(matched_terms))

    def _evaluate_simple_expression(self, expression: str, content: str,
                                    regex_mode: bool = False) -> Tuple[bool, List[str]]:
        """Evaluate simple boolean expression without parentheses"""
        matched_terms = []

        if expression.strip() in ['True', 'False']:
            return expression.strip() == 'True', []

        or_parts = re.split(r'\s+OR\s+', expression, flags=re.IGNORECASE)

        for or_part in or_parts:
            and_parts = re.split(r'\s+AND\s+', or_part.strip(), flags=re.IGNORECASE)
            and_result = True
            part_matched = []

            for and_part in and_parts:
                term = and_part.strip()
                # Handle True/False tokens from parenthesized sub-expression results
                if term == 'True':
                    continue
                if term == 'False':
                    and_result = False
                    break
                if term.upper().startswith('NOT '):
                    not_term = term[4:].strip()
                    if self._term_matches_content(not_term, content, regex_mode):
                        and_result = False
                        break
                else:
                    if self._term_matches_content(term, content, regex_mode):
                        part_matched.append(term)
                    else:
                        and_result = False
                        break

            if and_result:
                matched_terms.extend(part_matched)
                return True, matched_terms

        return False, matched_terms

    def _term_matches_content(self, term: str, content: str, regex_mode: bool = False) -> bool:
        """Check if a single term matches the content"""
        if regex_mode:
            try:
                compiled = re.compile(term.lower())
                # Use re.search with a length guard to mitigate ReDoS
                if len(content) > 100000:
                    content = content[:100000]
                return bool(compiled.search(content.lower()))
            except re.error:
                self.logger.warning(f"Invalid regex pattern: {term}")
                return term.lower() in content.lower()
        else:
            return term.lower() in content.lower()

    def _parse_date_string(self, date_str: str) -> Optional[datetime]:
        """Parse various date string formats to datetime object"""
        if not date_str:
            return None

        try:
            try:
                return datetime(*email.utils.parsedate(date_str)[:6])
            except (TypeError, ValueError):
                pass

            if HAS_DATEUTIL:
                return date_parser.parse(date_str, fuzzy=True)
            else:
                formats = [
                    '%Y-%m-%d',
                    '%Y-%m-%dT%H:%M:%S',
                    '%Y-%m-%d %H:%M:%S',
                    '%d/%m/%Y',
                    '%m/%d/%Y',
                    '%Y-%m-%dT%H:%M:%SZ',
                ]
                for fmt in formats:
                    try:
                        return datetime.strptime(date_str, fmt)
                    except ValueError:
                        continue

        except Exception as e:
            self.logger.debug(f"Failed to parse date '{date_str}': {e}")
            return None

    def _search_in_entry(self, entry, search_input: Union[str, List[str]],
                         search_mode: SearchMode = SearchMode.OR,
                         regex_mode: bool = False) -> Tuple[bool, List[str], str]:
        """Enhanced search for terms in a feed entry with boolean logic"""
        matched_terms = []
        search_expression = ""

        title = getattr(entry, 'title', '')
        summary = getattr(entry, 'summary', '')
        description = getattr(entry, 'description', '')
        content = f"{title} {summary} {description}".lower()

        if search_mode == SearchMode.BOOLEAN:
            if isinstance(search_input, list):
                search_expression = ' OR '.join(search_input)
            else:
                search_expression = search_input

            match_found, matched_terms = self._evaluate_boolean_expression(
                search_expression, content, regex_mode
            )
            return match_found, matched_terms, search_expression

        if isinstance(search_input, str):
            search_terms = [search_input]
        else:
            search_terms = search_input

        search_expression = f" {search_mode.value.upper()} ".join(search_terms)

        if search_mode == SearchMode.EXACT:
            phrase = ' '.join(search_terms)
            if regex_mode:
                try:
                    if re.search(phrase.lower(), content):
                        matched_terms = [phrase]
                        return True, matched_terms, search_expression
                except re.error:
                    if phrase.lower() in content:
                        matched_terms = [phrase]
                        return True, matched_terms, search_expression
            else:
                if phrase.lower() in content:
                    matched_terms = [phrase]
                    return True, matched_terms, search_expression
            return False, [], search_expression

        elif search_mode == SearchMode.AND:
            for term in search_terms:
                if self._term_matches_content(term, content, regex_mode):
                    matched_terms.append(term)
                else:
                    return False, [], search_expression
            return len(matched_terms) == len(search_terms), matched_terms, search_expression

        else:  # SearchMode.OR (default)
            for term in search_terms:
                if self._term_matches_content(term, content, regex_mode):
                    matched_terms.append(term)
            return len(matched_terms) > 0, matched_terms, search_expression

    def search_feeds(self, search_input: Union[str, List[str]],
                     feed_urls: Optional[List[str]] = None,
                     search_mode: SearchMode = SearchMode.OR, regex_mode: bool = False,
                     max_results_per_feed: Optional[int] = None,
                     max_results: Optional[int] = None,
                     since_date: Optional[datetime] = None) -> List[SearchResult]:
        """Search multiple RSS feeds concurrently with boolean logic"""
        if feed_urls is None:
            feed_urls = self.default_feeds

        valid_urls = [url for url in feed_urls if self._validate_url(url)]
        if len(valid_urls) != len(feed_urls):
            self.logger.warning(f"Removed {len(feed_urls) - len(valid_urls)} invalid URLs")

        all_results = []
        start_time = time.time()

        # Reset progress counter
        self._feeds_completed = 0
        self._feeds_total = len(valid_urls)

        if isinstance(search_input, list):
            search_desc = f"[{', '.join(search_input)}] with {search_mode.value.upper()} logic"
        else:
            search_desc = f"'{search_input}' with {search_mode.value.upper()} logic"

        if since_date:
            search_desc += f" since {since_date.strftime('%Y-%m-%d %H:%M')}"

        if not self.quiet:
            self.logger.info(f"Starting search for: {search_desc}")

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_url = {executor.submit(self._parse_single_feed, url): url for url in valid_urls}

            for future in as_completed(future_to_url):
                feed_url = future_to_url[future]
                try:
                    feed = future.result()
                    if feed is None:
                        continue

                    feed_title = getattr(feed.feed, 'title', 'Unknown Feed')
                    feed_results = []

                    for entry in feed.entries:
                        entry_date = None
                        published_str = getattr(entry, 'published', '')
                        if published_str:
                            entry_date = self._parse_date_string(published_str)

                        if since_date and entry_date:
                            if entry_date < since_date:
                                continue

                        match_found, matched_terms, search_expr = self._search_in_entry(
                            entry, search_input, search_mode, regex_mode
                        )
                        if match_found:
                            raw_summary = getattr(entry, 'summary', getattr(entry, 'description', 'No summary'))
                            result = SearchResult(
                                title=getattr(entry, 'title', 'No Title'),
                                link=getattr(entry, 'link', ''),
                                published=published_str or 'Unknown',
                                summary=_strip_html(raw_summary)[:500],
                                feed_title=feed_title,
                                feed_url=feed_url,
                                search_terms_matched=matched_terms,
                                search_expression=search_expr,
                                published_datetime=entry_date,
                            )
                            feed_results.append(result)

                            if max_results_per_feed and len(feed_results) >= max_results_per_feed:
                                break

                    all_results.extend(feed_results)
                    if not self.quiet:
                        self.logger.info(f"Found {len(feed_results)} matches in {feed_title}")

                except Exception as e:
                    self.logger.error(f"Error processing feed {feed_url}: {str(e)}")

        # Clear the progress line
        if not self.quiet and self._feeds_total > 0:
            print('', file=sys.stderr)

        # Remove duplicates based on link
        seen_links: Set[str] = set()
        unique_results = []
        for result in all_results:
            if result.link not in seen_links:
                seen_links.add(result.link)
                unique_results.append(result)

        # Always sort results by date (newest first)
        unique_results.sort(key=lambda x: x.published_datetime or datetime.min, reverse=True)

        # Apply global max results limit
        if max_results and len(unique_results) > max_results:
            unique_results = unique_results[:max_results]

        processing_time = time.time() - start_time
        date_filter_msg = f" since {since_date.strftime('%Y-%m-%d')}" if since_date else ""
        if not self.quiet:
            self.logger.info(
                f"Search completed in {processing_time:.2f} seconds. "
                f"Found {len(unique_results)} unique results from {len(valid_urls)} feeds{date_filter_msg}."
            )

        return unique_results

    def format_results(self, results: List[SearchResult], output_format: str = 'text') -> str:
        """Format search results in various formats"""
        if not results:
            return "No results found."

        if output_format.lower() == 'json':
            return json.dumps(
                [_serialize_result(result) for result in results],
                indent=2, ensure_ascii=False,
            )

        elif output_format.lower() == 'csv':
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(['Title', 'Link', 'Published', 'Feed', 'Matched Terms'])
            for result in results:
                writer.writerow([
                    _sanitize_csv_field(result.title),
                    result.link,
                    result.published,
                    _sanitize_csv_field(result.feed_title),
                    ', '.join(result.search_terms_matched),
                ])
            return output.getvalue()

        else:  # text format
            output_lines = []
            output_lines.append(f"\n🔍 Search Results ({len(results)} found)")
            output_lines.append("=" * 60)

            feed_groups: Dict[str, List[SearchResult]] = {}
            for result in results:
                if result.feed_title not in feed_groups:
                    feed_groups[result.feed_title] = []
                feed_groups[result.feed_title].append(result)

            for feed_title, feed_results in feed_groups.items():
                output_lines.append(f"\n📰 {feed_title} ({len(feed_results)} matches)")
                output_lines.append("-" * 40)

                for i, result in enumerate(feed_results, 1):
                    output_lines.append(f"\n{i}. {result.title}")
                    output_lines.append(f"   🔗 {result.link}")
                    output_lines.append(f"   📅 {result.published}")
                    output_lines.append(f"   🎯 Matched: {', '.join(result.search_terms_matched)}")
                    output_lines.append(f"   🔍 Expression: {result.search_expression}")
                    if result.summary and len(result.summary.strip()) > 0:
                        summary = result.summary.strip()
                        if len(summary) > 200:
                            summary = summary[:200] + "..."
                        output_lines.append(f"   📝 {summary}")

            return "\n".join(output_lines)

    def save_results(self, results: List[SearchResult], filename: str, output_format: str = 'json'):
        """Save results to file"""
        try:
            content = self.format_results(results, output_format)
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(content)
            self.logger.info(f"Results saved to {filename}")
        except Exception as e:
            self.logger.error(f"Failed to save results: {str(e)}")

    def list_feeds(self, feed_urls: Optional[List[str]] = None) -> str:
        """List all feeds that would be searched"""
        urls = feed_urls or self.default_feeds
        lines = [f"📡 Configured feeds ({len(urls)}):"]
        for i, url in enumerate(urls, 1):
            lines.append(f"  {i:2d}. {url}")
        return "\n".join(lines)


def load_config(config_file: str) -> Dict:
    """Load configuration from JSON file (supports feeds, timeout, workers, etc.)"""
    try:
        with open(config_file, 'r') as f:
            return json.load(f)
    except Exception:
        return {}


def main():
    """Main function with command line interface"""
    parser = argparse.ArgumentParser(description='Advanced RSS Feed Search Tool for Threat Intelligence')

    parser.add_argument('search_terms', nargs='*', help='Search terms to look for (use quotes for boolean expressions)')
    parser.add_argument('--expression', '-e', help='Boolean search expression (alternative to search_terms)')
    parser.add_argument('--mode', choices=['or', 'and', 'exact', 'boolean'], default='or',
                        help='Search mode: or (any term), and (all terms), exact (phrase), boolean (expression)')
    parser.add_argument('--feeds', '-f', nargs='+', help='RSS feed URLs to search (default: cybersecurity feeds)')
    parser.add_argument('--config', '-c', help='JSON config file with feed URLs and settings')
    parser.add_argument('--output', '-o', help='Output file to save results')
    parser.add_argument('--format', choices=['text', 'json', 'csv'], default='text',
                        help='Output format (default: text)')
    parser.add_argument('--regex', '-r', action='store_true',
                        help='Use regex patterns for search terms')
    parser.add_argument('--max-results', '-m', type=int,
                        help='Maximum total results')
    parser.add_argument('--max-per-feed', type=int,
                        help='Maximum results per feed')
    parser.add_argument('--since', '-s', type=str,
                        help='Show articles since date (e.g., "7d", "2024-01-01", "yesterday", "this week")')
    parser.add_argument('--timeout', '-t', type=int, default=30,
                        help='Timeout for feed requests in seconds (default: 30)')
    parser.add_argument('--workers', '-w', type=int, default=10,
                        help='Number of concurrent workers (default: 10)')
    parser.add_argument('--retries', type=int, default=1,
                        help='Number of retries for failed feed requests (default: 1)')
    parser.add_argument('--verbose', '-v', action='store_true',
                        help='Enable verbose logging')
    parser.add_argument('--quiet', '-q', action='store_true',
                        help='Suppress progress and info logging (only errors)')
    parser.add_argument('--no-cache', action='store_true',
                        help='Disable feed caching')
    parser.add_argument('--notify', choices=['slack', 'email'],
                        help='Send results via slack or email (suppresses stdout)')
    parser.add_argument('--list-feeds', action='store_true',
                        help='List configured feeds and exit')

    args = parser.parse_args()

    # Setup logging level
    if args.verbose:
        logging.getLogger('RSSFeedSearcher').setLevel(logging.DEBUG)
    elif args.quiet:
        logging.getLogger('RSSFeedSearcher').setLevel(logging.ERROR)

    # Load config (supports feeds, timeout, workers, retries)
    config = {}
    feed_urls = args.feeds
    config_path = args.config
    if not config_path and os.path.isfile('config.json'):
        config_path = 'config.json'
    if config_path:
        config = load_config(config_path)
        feed_urls = config.get('feeds', feed_urls)

    # Apply config defaults (CLI args take precedence)
    timeout = args.timeout if args.timeout != 30 else config.get('timeout', args.timeout)
    workers = args.workers if args.workers != 10 else config.get('workers', args.workers)
    retries = args.retries if args.retries != 1 else config.get('retries', args.retries)

    # Create searcher instance
    searcher = RSSFeedSearcher(
        timeout=timeout,
        max_workers=workers,
        cache_enabled=not args.no_cache,
        retries=retries,
        quiet=args.quiet,
    )

    # Handle --list-feeds
    if args.list_feeds:
        print(searcher.list_feeds(feed_urls))
        sys.exit(0)

    # Determine search input and mode
    if args.expression:
        search_input = args.expression
        search_mode = SearchMode.BOOLEAN
    elif args.search_terms:
        search_input = args.search_terms
        search_mode = SearchMode(args.mode)
    else:
        print("Error: Please provide search terms or an expression. Use --list-feeds to see configured feeds.")
        sys.exit(1)

    # Parse since date if provided
    since_date = None
    if args.since:
        since_date = parse_since_date(args.since)
        if since_date:
            if not args.quiet:
                print(f"📅 Filtering articles since: {since_date.strftime('%Y-%m-%d %H:%M')}", file=sys.stderr)
        else:
            print(f"Error: Invalid date format: {args.since}", file=sys.stderr)
            sys.exit(1)

    try:
        results = searcher.search_feeds(
            search_input=search_input,
            feed_urls=feed_urls,
            search_mode=search_mode,
            regex_mode=args.regex,
            max_results_per_feed=args.max_per_feed,
            max_results=args.max_results,
            since_date=since_date,
        )

        output = searcher.format_results(results, args.format)

        if args.notify and not results:
            if not args.quiet:
                print("No results found. Notification skipped.", file=sys.stderr)
        elif args.notify == 'slack':
            slack_cfg = config.get('slack', {})
            send_slack(slack_cfg, output)
            if not args.quiet:
                print("Results sent to Slack.", file=sys.stderr)
        elif args.notify == 'email':
            email_cfg = config.get('email', {})
            subject = f"TI Search Results: {' '.join(args.search_terms) if args.search_terms else args.expression}"
            send_email(email_cfg, subject, output)
            if not args.quiet:
                print("Results sent via email.", file=sys.stderr)
        else:
            print(output)

        if args.output:
            searcher.save_results(results, args.output, args.format)

        if args.format == 'text' and not args.quiet:
            feeds_searched = len(feed_urls) if feed_urls else len(searcher.default_feeds)
            print(f"\n📊 Summary: {len(results)} unique results from {feeds_searched} feeds")

    except KeyboardInterrupt:
        print("\nSearch interrupted by user", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error: {str(e)}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        print("🔍 RSS Feed Search Tool - Running default search for 'ransomware'...")
        searcher = RSSFeedSearcher()
        results = searcher.search_feeds(['ransomware'], search_mode=SearchMode.OR)
        print(searcher.format_results(results))
    else:
        main()
