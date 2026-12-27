# Forensic Tools

The container images of the forensic tools, which run as Fargate tasks. The stack in `packages/cdk`
creates the tasks, and [what the tools examine](../../docs/architecture.md#what-the-tools-examine)
describes the results.

## Structure

```
forensics-base/        # Image that the others are built on: entrypoint, reading and uploading
yara-tool/             # YARA rules
clamav-tool/           # ClamAV malware scan
evidence-miner-tool/   # Logins, accounts, services, scheduled tasks and settings
log2timeline-tool/     # Timeline of the logs, with Plaso
tests/                 # Tests of all of them
```

Each tool has its own `Dockerfile` and `requirements.txt`.

## Building

`bun run build` does not build the images. With Docker, run
[build-forensics-images.sh](../../scripts/build-forensics-images.sh) from the root of the repository:

```bash
DOCKER_DEFAULT_PLATFORM=linux/amd64 ./scripts/build-forensics-images.sh
```

The script asks AWS for the number of your account. Without AWS credentials, add `--account 000000000000`: only
`--push` needs the real one.

## Testing

With Python 3.11, as in the images:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest tests/
```
