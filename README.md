# portknock

Detects a port-knocking backdoor on one or more hosts.

The tool probes the backdoor port, sends the secret knock sequence with
`hping3`, then probes the backdoor port again:

```
SYN -> 13 -> 37 -> 30000 -> 3000   (knock sequence)
SYN -> 1337                        (backdoor port)
```

| Before knock | After knock | Verdict      | Exit code |
|--------------|-------------|--------------|-----------|
| closed       | open        | `INFECTED`   | 2         |
| open         | open        | `SUSPICIOUS` | 1         |
| anything else|             | `CLEAN`      | 0         |

When several hosts are checked, the exit code is the worst verdict.

## Requirements

- Python 3.12+
- `hping3` (`sudo apt install hping3`)
- root privileges (`hping3` sends raw packets)

## Install

```bash
uv sync                # or: python -m venv .venv && .venv/bin/pip install -e .
```

## Usage

```bash
# single host
sudo .venv/bin/python main.py 192.168.0.10

# several hosts from a file (one IP per line, # for comments)
sudo .venv/bin/python main.py -f local-net-ips.txt

# custom knock sequence, backdoor port and delay between knocks (ms)
sudo .venv/bin/python main.py 192.168.0.10 -k 13,37,30000,3000 -b 1337 -d 1000
```

| Option                  | Description                        | Default              |
|-------------------------|------------------------------------|----------------------|
| `target`                | target IP address                  |                      |
| `-f`, `--file`          | file with one IP per line          |                      |
| `-k`, `--knock`         | knock sequence, comma separated    | `13,37,30000,3000`   |
| `-b`, `--backdoor-port` | backdoor port                      | `1337`               |
| `-d`, `--delay`         | delay between knocks in ms         | `1000`               |
| `--no-color`            | disable coloured output            |                      |

Give either `target` or `-f`, not both.
