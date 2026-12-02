# CredBackup v0.2

An improved version of `cred_backup` (Windows Credential Manager backup), based on the original source code.

## What's New
- Clearer CLI: `cred_backup.exe stdout`, `cred_backup.exe <file>`, `-o <file>`, `-h/--help`.
- Exit codes: `0` success, `1` argument/initialization error, `2` backup error.
- Stricter validation when parsing credential blobs (bounds checks) to avoid invalid reads.
- Robustness fixes: token initialization, handle/parameter checks, safer SID list handling.
- More informative output: final summary (users/credentials) and clearer error messages.
- Added VS project: `cred_backup.vcxproj` (v143, x86/x64, Debug/Release).

## Usage
```powershell
.\cred_backup.exe -h
.\cred_backup.exe stdout
.\cred_backup.exe -o creds.txt
```

> Run as Administrator. Some environments/AV products may block dump behavior.

## Build (Visual Studio / MSBuild)
```powershell
msbuild .\cred_backup.sln /p:Configuration=Release /p:Platform=x64
```
Output: `bin\x64\Release\cred_backup.exe`

## Notes
- The code uses NT/Win32 APIs and low-level techniques from the original version.
- Build-verified in this environment; real functional testing requires Windows with admin privileges and existing credentials.
