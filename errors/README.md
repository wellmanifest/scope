# Katalog błędów i runbooków diagnostycznych (`scope`)

Katalog kodów diagnostycznych dla `wellmanifest/scope` zgodny ze standardem `wellmanifest/logs`:

| Kod | Opis |
| --- | --- |
| `SCOPE-URI-001` | Nieprawidłowy identyfikator `scope://<domain>/<org>/<project>(/<workspace>(/<user>))` |
| `SCOPE-URI-002` | Nieprawidłowy identyfikator `service://<scope>/<service>` |
| `SCOPE-PATH-001` | Nieprawidłowa ścieżka `[domain]/[org]/[project](/[workspace](/[user]))`, złe miejsce w drzewie lub niezgodność z `scope://` |
| `SCOPE-SECRET-001` | Wykryto klucz lub prefiks sekretu w dokumencie metadanych |
| `SCOPE-BIND-001` | Niezgodny `scope://` między warstwami (`identity`/`custody`/`runtime`/`delivery`/`consumer`) |
| `SCOPE-DERIVED-001` | Usługa pochodna ponownie używa wpisu poświadczenia źródłowego |
| `SCOPE-SCHEMA-001` | Brak lub błędna struktura schematu dokumentu |
