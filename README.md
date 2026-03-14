# 🔍 Trawl — RSS Feed Search Tool for Threat Intelligence

A powerful, concurrent RSS feed search tool designed for threat intelligence gathering. Search across multiple cybersecurity RSS feeds with advanced boolean logic, date filtering, and flexible output formats.

## ✨ Features

- 🚀 **Concurrent Processing**: Multiple feeds searched simultaneously
- 🧠 **Boolean Search Logic**: AND, OR, EXACT phrase, and complex boolean expressions
- 📅 **Date Filtering**: Filter articles by publication date with flexible formats
- 📊 **Multiple Output Formats**: Text, JSON, and CSV output
- 🎯 **Smart Caching**: Avoid re-fetching feeds with intelligent caching
- 🛡️ **Robust Error Handling**: Graceful handling of network failures and malformed feeds
- ⚙️ **Configurable**: External configuration files and extensive CLI options
- 🔍 **Regex Support**: Advanced pattern matching with regular expressions
- 📬 **Notifications**: Send results via Slack webhook or email (SMTP)

## 📦 Installation


### Basic Installation

```bash
git clone <repository-url>
cd trawl
```

### Prerequisites

```bash
# Required
pip install -r requirements.txt
```


## 🚀 Quick Start

### Default Search
```bash
# Run without arguments for default ransomware search
python trawl.py

# Basic search with multiple terms (OR logic)
python trawl.py ransomware malware phishing
```

## 📖 Usage

```
python trawl.py [search_terms] [options]
```

### Search Terms & Expressions

| Method | Description | Example |
|--------|-------------|---------|
| **Multiple Terms** | Space-separated terms | `python trawl.py ransomware malware` |
| **Boolean Expression** | Complex logic with --expression | `python trawl.py --expression "(APT OR advanced) AND persistent"` |

## 🔧 Command Line Options

### Search Parameters

| Option | Short | Description | Example |
|--------|-------|-------------|---------|
| `--mode` | | Search mode: `or`, `and`, `exact`, `boolean` | `--mode and` |
| `--expression` | `-e` | Boolean search expression | `-e "(malware OR virus) AND NOT test"` |
| `--regex` | `-r` | Enable regex pattern matching | `-r` |
| `--since` | `-s` | Filter by publication date | `--since 7d` |

### Output, Format & Notifications

| Option | Short | Description | Example |
|--------|-------|-------------|---------|
| `--format` | | Output format: `text`, `json`, `csv` | `--format json` |
| `--output` | `-o` | Save results to file | `-o results.json` |
| `--notify` | | Send results via `slack` or `email` (suppresses stdout) | `--notify email` |
| `--verbose` | `-v` | Enable verbose logging | `-v` |

### Performance & Sources

| Option | Short | Description | Example |
|--------|-------|-------------|---------|
| `--feeds` | `-f` | Custom feed URLs | `-f "https://example.com/feed"` |
| `--config` | `-c` | JSON configuration file | `-c feeds.json` |
| `--max-results` | `-m` | Limit results per feed | `-m 10` |
| `--workers` | `-w` | Concurrent workers (default: 10) | `-w 20` |
| `--timeout` | `-t` | Request timeout in seconds (default: 30) | `-t 60` |
| `--no-cache` | | Disable feed caching | `--no-cache` |

## 🔍 Search Modes

### 1. OR Mode (Default)
Find articles containing **any** of the search terms.

```bash
python trawl.py ransomware malware --mode or
# Articles containing "ransomware" OR "malware"
```

### 2. AND Mode
Find articles containing **all** search terms.

```bash
python trawl.py ransomware attack --mode and
# Articles containing "ransomware" AND "attack"
```

### 3. EXACT Mode
Find articles containing the **exact phrase**.

```bash
python trawl.py "advanced persistent threat" --mode exact
# Articles containing the exact phrase "advanced persistent threat"
```

### 4. BOOLEAN Mode
Complex boolean expressions with parentheses and operators.

```bash
# Complex searches with grouping
python trawl.py --expression "(ransomware OR malware) AND (attack OR breach)"

# Exclude false positives
python trawl.py --expression "APT AND NOT (simulation OR test)"

# Nested conditions
python trawl.py --expression "(CVE AND critical) OR (0-day AND exploit)"
```

#### Boolean Operators
- **AND**: Both terms must be present
- **OR**: Either term can be present
- **NOT**: Exclude terms
- **Parentheses**: Group expressions

## 📅 Date Filtering

### Relative Dates
```bash
# Last 7 days
python trawl.py malware --since 7d

# Last 24 hours
python trawl.py CVE --since 24h

# Last 2 weeks
python trawl.py APT --since 2w

# Last month
python trawl.py phishing --since 1m
```

### Date Shortcuts
```bash
# Today's articles
python trawl.py ransomware --since today

# Yesterday's articles
python trawl.py malware --since yesterday

# This week's articles
python trawl.py APT --since "this week"

# This month's articles
python trawl.py phishing --since "this month"
```

### Absolute Dates
```bash
# Specific date
python trawl.py ransomware --since "2024-01-01"

# Date with time
python trawl.py malware --since "2024-01-15 09:00:00"

# Various formats supported
python trawl.py APT --since "02/15/2024"
```

## 📊 Output Formats

### Text Format (Default)
Human-readable output with emojis and formatting.

```bash
python trawl.py ransomware --format text
```

### JSON Format
Structured data for programmatic processing.

```bash
python trawl.py malware --format json --output results.json
```

### CSV Format
Spreadsheet-compatible format.

```bash
python trawl.py APT --format csv --output report.csv
```

## ⚙️ Configuration

### Configuration File
Create a `config.json` file to manage feed URLs, performance settings, and notification channels:

```json
{
  "feeds": [
    "https://www.bleepingcomputer.com/feed/",
    "https://feeds.feedburner.com/TheHackersNews",
    "https://www.darkreading.com/rss.xml",
    "https://custom-security-blog.com/feed/"
  ],
  "timeout": 30,
  "workers": 10,
  "retries": 1,
  "slack": {
    "webhook_url": "https://hooks.slack.com/services/XXX/YYY/ZZZ"
  },
  "email": {
    "smtp_host": "smtp.gmail.com",
    "smtp_port": 465,
    "smtp_user": "user@gmail.com",
    "smtp_password": "app-password",
    "from_addr": "user@gmail.com",
    "to_addrs": ["recipient@example.com"]
  }
}
```

Use with:
```bash
python trawl.py ransomware --config config.json
```



## 🎯 Advanced Examples

### Complex Threat Hunting
```bash
# Recent APT activities
python trawl.py --expression "(APT OR 'advanced persistent') AND (threat OR attack)" --since 3d

# Critical vulnerabilities
python trawl.py --expression "(CVE AND critical) OR (0-day AND exploit)" --since 1w

# Ransomware intelligence
python trawl.py --expression "ransomware AND (group OR gang OR family)" --since 2w
```

### Monitoring Specific Threats
```bash
# Monitor specific malware families
python trawl.py --expression "(Conti OR LockBit OR BlackCat) AND ransomware" --since today

# Track vulnerability exploits
python trawl.py --expression "exploit AND (CVE OR vulnerability)" --since 24h
```

### Research & Analysis
```bash
# Industry-specific threats
python trawl.py --expression "(healthcare OR medical) AND (breach OR attack)" --since 1m

# Supply chain attacks
python trawl.py --expression "'supply chain' AND (attack OR compromise)" --since 2w
```

### Export & Reporting
```bash
# Daily threat summary
python trawl.py --expression "critical OR high" --since today --format csv --output daily_threats.csv

# Weekly APT report
python trawl.py APT --since 7d --format json --output apt_weekly.json
```

### Notifications
```bash
# Send results to Slack (requires slack.webhook_url in config.json)
python trawl.py ransomware --notify slack --config config.json

# Send results via email (requires email settings in config.json)
python trawl.py ransomware --notify email --config config.json

# Combine with other options — file save still works alongside --notify
python trawl.py malware --notify email --output results.json --format json --since 7d
```

> **Note:** When `--notify` is used, stdout output is suppressed. If a `config.json` file exists in the current directory, it will be loaded automatically when `--notify` is specified (no need for `--config`).

## 🚀 Performance Tuning

### Optimize for Speed
```bash
# Increase concurrent workers
python trawl.py ransomware --workers 20

# Reduce timeout for faster processing
python trawl.py malware --timeout 15

# Limit results per feed
python trawl.py APT --max-results 5
```

### Optimize for Accuracy
```bash
# Disable caching for real-time data
python trawl.py phishing --no-cache

# Use longer timeout for slow feeds
python trawl.py ransomware --timeout 60

# Enable verbose logging for debugging
python trawl.py malware --verbose
```

## 🔍 Regex Examples

### Pattern Matching
```bash
# IP addresses
python trawl.py --regex --expression "\\b(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\b"

# Email patterns
python trawl.py --regex --expression "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}"

# Hash patterns (MD5/SHA)
python trawl.py --regex --expression "[a-fA-F0-9]{32,64}"
```

## 🛠️ Troubleshooting

### Common Issues

**Date parsing errors:**
```bash
# Install enhanced date parsing
pip install python-dateutil
```

**Network timeouts:**
```bash
# Increase timeout
python trawl.py ransomware --timeout 60
```

**Too many results:**
```bash
# Limit results per feed
python trawl.py malware --max-results 10
```

**Feed errors:**
```bash
# Enable verbose logging
python trawl.py APT --verbose
```

## 📬 Notification Setup

### Slack
1. Create an [Incoming Webhook](https://api.slack.com/messaging/webhooks) in your Slack workspace
2. Add the webhook URL to `config.json` under `slack.webhook_url`
3. Long results are automatically chunked into multiple messages (~4K chars each)

### Email
1. Add your SMTP settings to `config.json` under `email`
2. Port **465** uses direct SSL (`SMTP_SSL`), port **587** uses STARTTLS
3. For Gmail, use an [App Password](https://support.google.com/accounts/answer/185833) (requires 2-Step Verification)
4. `to_addrs` accepts a list of recipients

## 🔒 Security Considerations

- The tool makes HTTP requests to RSS feeds
- SMTP credentials and Slack webhook URLs in `config.json` should be kept private — add `config.json` to `.gitignore`
- Feed caching is temporary (5 minutes by default)
- All network requests respect standard timeouts

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🆘 Support

For issues and questions:
- Check the verbose output with `-v` flag
- Ensure all dependencies are installed
- Verify internet connectivity to RSS feeds
- Review the troubleshooting section above

---

**Happy Threat Hunting! 🕵️‍♂️🔍**