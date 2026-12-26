# TheChattingPlatform (Worker + D1)

Soukromá chatovací platforma ve stylu messengeru běžící na **jednom Cloudflare Workeru** (API + frontend v jednom) a **Cloudflare D1**.

## Co obsahuje

- Přátelé přes unikátní `user_code` (8 znaků)
- Soukromé 1:1 chaty a skupinové chaty bez veřejného globálního kanálu
- Pozvánky přátel do skupin, role ve skupině (owner/admin/member), mazání skupin
- Profilová fotka (URL) na uživateli
- Mazání účtu přes potvrzovací e-mailový kód
- Jitsi Meet embed volání se signalizací přes polling endpointy
- PWA podpora (installovatelná appka, manifest, service worker, offline app shell)
- Frontend v jednom HTML (tmavý WhatsApp-like UI)
- Polling synchronizace (2.5s)
- Ověření účtu přes EmailJS REST API
- Hashování hesel: `SHA-256` + náhodná sůl (Web Crypto API)

## Rychlé spuštění

1. Vytvoř D1 databázi:
   ```bash
   npx wrangler d1 create chat-db
   ```
2. Doplň `database_id` do `wrangler.toml`.
3. Inicializuj schéma:
   ```bash
   npx wrangler d1 execute chat-db --remote --file=schema.sql
   ```
4. Nastav tajný klíč pro tokeny:
   ```bash
   npx wrangler secret put AUTH_SECRET
   ```
5. Doplň proměnné `EMAILJS_SERVICE_ID`, `EMAILJS_TEMPLATE_ID`, `EMAILJS_USER_ID` ve Worker Variables/Secrets.
6. Lokální vývoj:
   ```bash
   npx wrangler dev
   ```
7. Deploy:
   ```bash
   npx wrangler deploy
   ```

## Důležité poznámky

- Tato verze **nepoužívá veřejnou výchozí místnost**.
- Schéma je nové; pokud máš starou databázi z předchozí verze, založ novou D1 DB a nahraj nové `schema.sql`.
