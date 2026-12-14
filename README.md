# KSP Police MDT — Roleplay

Panel KSP do fikcyjnej rozgrywki roleplay. Zawiera logowanie, role, służbę, funkcjonariuszy, mandaty, wyroki, dokumentację, taryfikator, panel administracyjny i dziennik zmian.

## Wymagania
- Node.js 20 lub nowszy
- npm

## Uruchomienie lokalne
1. Rozpakuj projekt.
2. W terminalu, w folderze projektu, wykonaj:
   ```bash
   npm install
   ```
3. Skopiuj `.env.example` do `.env`.
4. Zmień `SESSION_SECRET` na długi losowy sekret oraz ustaw własne `ADMIN_USERNAME` i `ADMIN_PASSWORD`.
5. Uruchom:
   ```bash
   npm start
   ```
6. Otwórz `http://localhost:3000`.

Pierwsze uruchomienie utworzy bazę `ksp.sqlite` i konto administratora z danymi z pliku `.env`.

## Funkcje
- Logowanie i sesje serwerowe; hasła przechowywane jako bcrypt hash.
- Role `admin` i `officer`.
- Rozpoczęcie i zakończenie służby oraz rejestr godzin.
- Mandaty, wyroki, raporty i taryfikator.
- Administrator: konta, role, stopnie, aktywność, edycja/usuwanie mandatów, wyroków, zmian służby i raportów, taryfikator, dziennik audytowy.
- SQLite jako lokalna baza danych.

## Ważne przed publikacją w internecie
To jest działający starter do RP, nie certyfikowany system produkcyjny. Przed wystawieniem publicznie:
- Włącz HTTPS i ustaw `NODE_ENV=production`.
- Ustaw unikalny `SESSION_SECRET` i mocne hasło administratora.
- Dodaj kopie zapasowe plików `ksp.sqlite` i `sessions.sqlite`.
- Dodaj ochronę CSRF, limity prób logowania, politykę retencji i monitoring.
- Nie wpisuj prawdziwych danych osobowych ani rzeczywistych danych operacyjnych. Używaj wyłącznie fikcyjnych danych RP.

Dane taryfikatora startowego są przykładowe i należy je dostosować do regulaminu serwera.
