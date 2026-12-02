# CredBackup v0.2

Versiune ?mbun?t??it? a `cred_backup` (Windows Credential Manager backup), bazat? pe codul surs? original.

## Ce e nou
- CLI mai clar: `cred_backup.exe stdout`, `cred_backup.exe <fisier>`, `-o <fisier>`, `-h/--help`.
- Coduri de ie?ire: `0` succes, `1` eroare de argument/ini?ializare, `2` eroare la backup.
- Valid?ri mai stricte la parsarea blob-urilor de creden?iale (bounds checks) pentru a evita citiri invalide.
- Fixuri de robuste?e: ini?ializare token, verific?ri handle/parametri, gestionare mai sigur? a listei de SID-uri.
- Output mai informativ: sumar final (utilizatori/credidentiale) ?i mesaje de eroare mai clare.
- Proiect VS ad?ugat: `cred_backup.vcxproj` (v143, x86/x64, Debug/Release).

## Utilizare
```powershell
.\cred_backup.exe -h
.\cred_backup.exe stdout
.\cred_backup.exe -o creds.txt
```

> Ruleaz? ca Administrator. Unele medii/AV pot bloca comportamentul de dump.

## Build (Visual Studio / MSBuild)
```powershell
msbuild .\cred_backup.sln /p:Configuration=Release /p:Platform=x64
```
Output: `bin\x64\Release\cred_backup.exe`

## Note
- Codul folose?te API-uri NT/Win32 ?i tehnici low-level din versiunea original?.
- Testat la compilare ?n acest mediu; testul func?ional real necesit? Windows cu privilegii/admin ?i creden?iale prezente.
