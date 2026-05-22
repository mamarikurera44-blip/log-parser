# Log Parser

Parse log files, detect anomalies, and generate analysis reports.

## Usage

```bash
python3 parser.py access.log
python3 parser.py app.log --format syslog
python3 parser.py server.log --errors-only
python3 parser.py nginx.log --json
```

## Supported Formats

- Apache/Nginx access logs (auto-detected)
- Syslog format
- Generic timestamped logs (YYYY-MM-DD HH:MM:SS [LEVEL] message)

## Features

- Auto-detect log format
- Status code distribution
- Top paths and IPs
- Error rate calculation
- Filter errors only
- JSON export
