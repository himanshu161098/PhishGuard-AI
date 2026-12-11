# Safe Project Archive & Release Packaging Guide

Never compress the entire repository with raw `Compress-Archive` or `zip -r`, because local `.env` files, `backend/phishguard.db`, logs, or keystores could be included accidentally.

Always generate shareable project archives using the exclusion-verified packager:

```bash
python deployment/packaging/create_safe_archive.py --output deployment/packaging/phishguard-ai-clean.zip
```

## Strictly Excluded Files & Patterns
- `.env`, `.env.*` (all environment secret files, while preserving `.env.example`)
- Private keys, certificates, and keystores: `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `keystore.properties`
- Credential backups and local config secrets: `*.bak`, `*.cred`, `*credentials*.json`, desktop `config.json`, `local.properties`
- Local user databases and logs: `*.db`, `*.sqlite`, `*.sqlite3`, `phishguard.db`, `*.log`
- Build artifacts and caches: `build/`, `dist/`, `*.exe`, `*.apk`, `node_modules/`, `.gradle/`, `__pycache__/`, `.pytest_cache/`, `*.zip`

## Preserved Assets
- `.env.example` (template placeholders only)
- `.gitignore`
- `docs/` and public documentation
