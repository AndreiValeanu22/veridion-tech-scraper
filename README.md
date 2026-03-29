# Website Technologies Scraper

Scaneaza o lista de domenii si detecteaza tehnologii folosite (CMS, analytics, CDNs, chat, payments etc.). Output-ul include **dovezi** pentru fiecare tehnologie (ex: script URL, header, cookie).

## Setup

1. Instaleaza dependintele:
   - `python -m pip install -r requirements.txt`
2. Descarca fisierul cu domenii din challenge si salveaza-l in `data/domains.txt` (un domeniu pe linie).

## Rulare

```
python solution.py --input data/domains.txt --output output/technologies.jsonl --workers 8 --timeout 12
```

Output-ul este un JSONL, cate un obiect per domeniu:
```
{"domain":"example.com","url":"https://example.com","status":"ok","technologies":[...]}
```

## Cum detecteaza

- **Headers & cookies**: semnale pentru CDNs (Cloudflare, CloudFront), platforme (Shopify, WordPress).
- **HTML & scripts**: pattern-uri in `<script src>` si inline scripts (GTM, GA, FB Pixel, Hotjar, etc.).
- **Wappalyzer**: detectie complementara pentru mai multe tehnologii.

## Debate topics

### 1) Probleme principale in implementarea curenta
- **Fals-pozitive**: unele scripturi sunt shared sau carcate conditionat.
- **Fals-negative**: site-uri cu continut incarcat dinamic (CSR) pot ascunde tehnologii.
- **Rate limits / bot protection**: unele domenii blocheaza scraping-ul.
- **Costul fetch-urilor**: fiecare domeniu cere request HTTP (uneori mai multe).

**Cum as imbunatati:**
- Headless browser pentru pagini care incarca tehnologiile dupa `DOMContentLoaded`.
- Cache de rezultate + retry policy inteligenta.
- Heuristici pe baza de DNS (CNAME), TLS cert, si fingerprinting.
- Pipeline de detectie in mai multe etape (cheap -> expensive).

### 2) Scalare la milioane de domenii (1-2 luni)
- Arhitectura distribuita: job queue + workers autoscalati (Kubernetes).
- Crawl prioritizat + limite per host/ASN.
- Stocare rezultatele incremental (S3/Parquet + metadate).
- Deduplicare semnale comune (CDN/analytics) si mapare partiala.
- Observabilitate: metrics pentru success rate, latency, block rate.

### 3) Descoperirea de tehnologii noi
- Mining pe script URLs si pattern-uri noi.
- Clustering pe fingerprint-uri (headers, JS globals, network).
- Active learning: sample-uri manuale validate.
- Integrari cu baze publice (Wappalyzer rules, BuiltWith).

## Livrabile

- `solution.py` — codul de colectare.
- `output/technologies.jsonl` — rezultate generate.
- `README.md` — explicatii + analiza.


## Rezultate
- Domenii ok: 189
- Tehnologii unice: 123
