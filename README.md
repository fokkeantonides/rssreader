# RSS Reader

Een snelle, lichte en zelfgehoste RSS/Atom feed reader in **PHP**, **JSON** en **Vanilla JavaScript** — zonder database, met een strak dark-mode design en ingebouwde login.

🔗 **Live:** [https://www.fokke-antonides.nl/rssreader/rss.php](https://www.fokke-antonides.nl/rssreader/rss.php)

---

## Functionaliteiten

* **Geen database nodig:** Alle feeds, instellingen, gelezen-statussen, favorieten en cache worden opgeslagen als compacte JSON-bestanden.
* **Parallelle cURL-fetching:** Haalt feeds in batches parallel op met automatische caching (standaard 30 minuten) en fallback naar `file_get_contents`.
* **Automatische historie & weekgroepering:** Bewaart tot 1.000 artikelen in het archief en groepeert ze overzichtelijk per ISO-week (*Deze week*, *Vorige week*, etc.).
* **AJAX-interacties (geen page reload):**
  * Artikelen markeren als gelezen/ongelezen en bewaren als favoriet (★) gebeurt direct op de achtergrond via `fetch()`.
  * Klikken op **"Open artikel"** zet het item automatisch op gelezen.
* **Categorieën & responsive sidebar:**
  * Desktop: Vaste sidebar met inklapbare categorieën (onthouden in `localStorage`) en ongelezen-tellers per feed en categorie.
  * Mobiel: Compacte filter-chips bovenaan de pagina.
* **Feedbeheer & OPML:** Feeds toevoegen, aan-/uitzetten, indelen/hernoemen per categorie, en **OPML importeren & exporteren**.
* **Beveiliging:** Eenvoudige, veilige sessieloze cookie-login met HMAC-SHA256 handtekening (`HttpOnly`, `SameSite=Lax`, `Secure` bij HTTPS).
* **Embed-modus:** Ondersteunt `?embed=1` en `?limit=N` om de feed reader compact in een iframe (bijv. in DokuWiki) te tonen.

---

## Bestandsstructuur

```text
rssreader/
├── rss.php              # Hoofdapplicatie (backend logica, login, HTML & AJAX-script)
├── rss.css              # Dark-mode styling (responsive grid & sidebar)
├── rss_feeds.json       # Feedlijst & categorieën (automatisch aangemaakt)
├── rss_cache.json       # Archief van opgehaalde artikelen (max 1.000)
├── rss_state.json       # ID's van gelezen artikelen (max 5.000)
├── rss_favorites.json   # Opgeslagen favorieten
└── rss_settings.json    # Instellingen (max items/feed, alleen ongelezen)