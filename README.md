# TheChattingPlatform (Worker + D1)

Soukromá chatovací platforma ve stylu messengeru běžící na **jednom Cloudflare Workeru** (API + frontend v jednom) a **Cloudflare D1**.

## Stav projektu

### ✅ Aktuálně funguje

- Registrace, e-mailové ověření, přihlášení
- Přátelé přes unikátní `user_code` (8 znaků)
- Soukromé 1:1 chaty a skupinové chaty
- Ukládání a načítání historie zpráv (polling sync)
- Spolehlivější odesílání zpráv i při výpadku (fronta + automatické opakování po reconnectu)
- Role ve skupině (owner/admin/member), pozvánky, mazání skupin
- PWA instalace (manifest + service worker + app shell cache)

### ⚠️ Experimentální / omezené

- Hovory jsou přes **Jitsi embed** se signalizací přes polling endpointy.
- Stabilita hovoru závisí na externí službě Jitsi a síti klienta.
- Účastníci hovoru v UI jsou odvození ze signalizačních eventů, takže okrajově nemusí být stav okamžitě přesný při náhlém odpojení.

### 🧭 Plán (není hotovo)

- Indikátory doručení a přečtení
- Vyhledávání ve zprávách
- Blokování a nahlašování uživatelů
- Lepší mobilní UX a přístupnost (a11y)
- Rozšíření testů a CI

### ⏸️ Nevyvíjí se

- Vlastní full WebRTC infrastruktura (SFU/STUN/TURN stack) není cílem tohoto repa.

## Bezpečnostní realita

- **End-to-end šifrování není implementované.**
- Přenos k aplikaci běží přes HTTPS/TLS, data jsou ale dostupná serverové části Workeru a v D1.
- Hesla používají `SHA-256 + sůl` (Web Crypto API); pro produkční hardening je vhodné přejít na memory-hard KDF (Argon2/scrypt).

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
- In-app oznámení (nová zpráva, nová žádost, přidání do skupiny) + browser notifikace při povolení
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

## Priorita stabilizace (doporučeno)

1. Spolehlivost chatu (doručení, historie, reconnect, chybové stavy)
2. Testy + CI pro auth, zprávy, oprávnění a call flow
3. Teprve potom další UX features

## Důležité poznámky

- Tato verze **nepoužívá veřejnou výchozí místnost**.
- Schéma je nové; pokud máš starou databázi z předchozí verze, založ novou D1 DB a nahraj nové `schema.sql`.
- Worker při startu provádí bezpečnou mini-migraci pro idempotentní zprávy (`messages.client_msg_id` + unikátní index), takže není nutný ruční ALTER pro běžný upgrade.
