# PhishGuard AI — Desktop Installation & Windows Packaging

## Run from Source
```powershell
pip install -r desktop/requirements.txt
python desktop/windows/main.py
```

## Build Windows Executable (PyInstaller)
```powershell
pip install pyinstaller
cd desktop\windows
pyinstaller phishguard_desktop.spec
```
Output executable: `desktop/windows/dist/PhishGuardAI-Desktop.exe`.
Do NOT bundle `.env` or `config.json` inside the executable.
