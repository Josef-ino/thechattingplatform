# Cloudflare Chat (Worker + D1)

Jednoduchá chatovací platforma běžící na **jednom Cloudflare Workeru** (API + frontend v jednom) a **Cloudflare D1**.

## Co obsahuje

- Endpointy:
  - `POST /api/register`
  - `POST /api/verify`
  - `POST /api/login`
  - `POST /api/sync`
  - `POST /api/rooms`
  - `POST /api/messages`
- Frontend v jednom HTML (Discord-like dark UI)
- Polling synchronizace (2.5s)
- Ověření účtu přes EmailJS REST API
- Hashování hesel: `SHA-256` + náhodná sůl (Web Crypto API)

## Rychlé spuštění

1. Vytvoř D1 databázi:
   ```bash
   npx wrangler d1 create cloudflare-chat-db
   ```
2. Doplň `database_id` do `wrangler.toml`.
3. Inicializuj schéma:
   ```bash
   npx wrangler d1 execute cloudflare-chat-db --remote --file=schema.sql
   ```
4. Nastav tajný klíč pro tokeny:
   ```bash
   npx wrangler secret put AUTH_SECRET
   ```
5. Doplň proměnné `EMAILJS_SERVICE_ID`, `EMAILJS_TEMPLATE_ID`, `EMAILJS_USER_ID` ve `wrangler.toml` (nebo použij `wrangler secret put`, pokud chceš mít i tyto hodnoty neveřejné).
6. Lokální vývoj:
   ```bash
   npx wrangler dev
   ```
7. Deploy:
   ```bash
   npx wrangler deploy
   ```

## Poznámky

- Výchozí místnost se zakládá jako `# obecny` (`name = "obecny"`).
- Endpoint `/api/sync` vrací:
  - všechny místnosti,
  - online uživatele (`verified = 1`, aktivita < 10s),
  - posledních 50 zpráv pro zadaný room.
