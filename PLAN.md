# `smarterdns` - Arkkitehtuuri- ja toteutussuunnitelma

> *"harderdns done right"*: salamannopea, CGNAT-immuuni paikallinen ja lähiverkon DNS-multiplekseri + sisäänrakennettu mainosten esto (Pi-hole-korvaaja) yhdessä Rust-binäärissä.

## 1. Ydintavoitteet

1. **Nolla CGNAT-porttivuotoa:** Pysyvä pipelined **DoT (DNS-over-TLS, portti 853, `rustls`)** per upstream (1 TCP+TLS-putki / upstream = **0 UDP-CGNAT-slottia**). Lisäksi tuki pysyvälle pipelined TCP:lle (`tcp://`) ja pinnatulle 1-socket-UDP:lle (`udp://`) paikallisille upstreameille sekä automaattinen fallback, jos hotelli-Wi-Fi estää portin 853.
2. **Webbiselailu tuntuu ~0 ms:ltä:**
   - **TTL-cache** (min/max sisäinen TTL + negatiivinen `NXDOMAIN`-välimuisti) + **lyhyt asiakas-TTL** (`client_ttl_max = 10 s`, estoille `block_ttl = 2 s`, säädettävissä jopa `0 s`:ään): selaimet eivät jää kiinni vanhoihin estoihin/yliajoihin kun klikkaat Web-UI:sta Allow/Pause, mutta `smarterdns` vastaa omasta RAM-cachestaan ~0,1 ms:ssa ilman ylimääräistä upstream-liikennettä.
   - **Singleflight** (identtiset rinnakkaiset kyselyt yhdistetään yhteen upstream-hakuun).
   - **Prefetch** (kun käytetyn domainin TTL:stä on alle 10 % jäljellä, palautetaan heti cachesta ~0,1 ms:ssa ja päivitetään taustalla).
   - **Serve-stale (RFC 8767)** (lyhyessä verkkokatkossa / Wi-Fi <-> 5G -vaihdossa vanhentunutkin vastaus palautetaan 15 s TTL:llä taustapäivityksen ajaksi).
   - **Oletusstrategia `race`:** rinnakkainen haku kaikille pysyville DoT-putkille (ensimmäinen `NOERROR` voittaa; `SERVFAIL`/`REFUSED` ohitetaan). Valinnainen `--strategy hedge` (nopein EWMA ensin, hedge ~40 ms kohdalla) korkean QPS:n bottifarmeille.
3. **Täysi Pi-hole-tasoinen mainosten esto + web-UI:**
   - Tukee `hosts`-, domain- ja AdBlock (`||example.com^`) -estolistoja URL:sta ja tiedostosta, automaattisella taustapäivityksellä (atominen vaihto, 0 ms katko).
   - Oletuslistat heti käyttövalmiina (esim. HaGeZi Multi Pro / OISD, jolloin `hs.fi`, `seiska.fi`, `is.fi`, `iltalehti.fi` pysyvät puhtaina ilman säätöä).
   - Paikalliset override- ja wildcard-säännöt + split-DNS (esim. `lan.ip0.fi` reitittimelle).
   - Yhden binäärin sisään pakattu tumma **web-hallintapaneeli** (`--web 127.0.0.1:8053` / `0.0.0.0:8053`): reaaliaikaiset tilastot, live-kyselyloki suodattimilla, yhden klikkauksen **Allow / Block**, sekä **Pause (5m / 15m / 1h)**. Muutokset tallentuvat omaan tilatiedostoon (`state.json`).
4. **Kolme käyttötilaa samalla binäärillä:**
   - **Linux-läppäri (Fedora):** `systemd --user` -palvelu portissa `127.0.0.1:5353` `systemd-resolved`:in upstreamina -> Tailscale (`*.ts.net`), lähiverkon domainit ja VPN:t säilyvät ehjinä. `/proc/net/route`-seuranta uusii DoT-putket välittömästi `bestlinkd`:n Wi-Fi <-> 5G -vaihdossa tai unesta herätessä.
   - **Kotiverkon DNS / Pi-hole:** `--listen 0.0.0.0:53 --web 0.0.0.0:8053` + `Containerfile`.
   - **Docker/Podman-sidecar (Supervisor-botit):** `--listen 127.0.0.1:53 --resolv --strategy hedge --no-blocklist` (vastaa vanhan `harderdns`:n sidecar-käyttöä ilman 3-9x porttiräjähdystä).

## 2. Projektirakenne (`/home/mpa/Projects/smarterdns`)

```text
smarterdns/
  Cargo.toml              # tokio + rustls + webpki-roots + serde/toml (minimaalinen, 100 % Rust)
  Containerfile           # kevyt Fedora/distroless multi-stage sidecar & kotiserveri-image
  README.md
  smarterdns.example.toml
  systemd/
    smarterdns.service
  scripts/
    podman.sh             # build & test nimetyillä Podman-volyymeilla (smarterdns-cargo-home/target)
    install-laptop.sh     # binääri ~/.local/bin + systemd --user + valinnainen resolved-kytkentä
  src/
    main.rs               # CLI (run, test, status, allow, block, pause, reload), käynnistys
    config.rs             # Zero-config oletukset + TOML-konffi + state.json persistenssi
    dns.rs                # Puhdas RFC 1035 / EDNS0 wire-parseri, TXID-rewrite, TTL-rewrite, block-vastaus
    cache.rs              # Puhdas LRU/TTL-cache + singleflight + prefetch + serve-stale + yksikkötestit
    filter.rs             # Puhdas estolista-trie (hosts / domain / ||adblock^ / wildcard) + yksikkötestit
    router.rs             # Puhdas race / hedge / failover -päätöslogiikka + EWMA + yksikkötestit
    upstream.rs           # Pysyvä pipelined DoT (rustls), pipelined TCP, pinned UDP, DoT-fallback, /proc/net/route
    server.rs             # UDP + TCP DNS-kuuntelija (127.0.0.1:5353 tai 0.0.0.0:53)
    blocklist_sync.rs     # Estolistojen taustalataus, levyvälimuisti ja atominen päivitys
    web.rs                # Kevyt HTTP-API + sisäänrakennettu SPA-hallintapaneeli + live-lokirengaspuskuri
```

## 3. Riippuvuudet (pidetään tiukkana, puhdasta Rustia)

- `tokio` (async verkko-I/O, ajastimet, kanavat)
- `rustls` + `tokio-rustls` + `webpki-roots` (puhdas Rust DoT + HTTPS estolistojen hakuun, ei OpenSSL-riippuvuuksia)
- `serde` + `serde_json` + `toml` (konffi, `state.json`, web-API)
- Ei raskasta DNS-frameworkia eikä raskasta web-frameworkia — oma puhdas RFC 1035 -koodekki (~300 riviä, täysin testattu) ja oma kevyt HTTP/1.1-reititin (~250 riviä).

## 4. Vahvistus- ja testausstrategia

1. **Yksikkötestit (laiteriippumaton ydin):**
   - `dns.rs`: kysely/vastaus-roundtrip, nimikompressio, TTL-päivitys, synteettinen `0.0.0.0`/`::`-estovastaus.
   - `cache.rs`: cache hit, TTL-vanheneminen, negatiivinen cache, prefetch-kynnys (<10 %), serve-stale.
   - `filter.rs`: `hosts`-, AdBlock `||domain^`-, alidomain-, wildcard- ja allowlist-prioriteetti (allow voittaa aina blockin), pause-ajastin.
   - `router.rs`: `race` (`SERVFAIL` ohitetaan kun toinen vastaa `NOERROR`), `hedge` (viivästetty toinen haku), `failover`, EWMA-järjestys.
2. **Podman-build & live-verifiointi:**
   - `cargo test` + `cargo build --release` Podman-kontissa nimetyillä volyymeilla.
   - Live-testi läppärillä (`smarterdns run --listen 127.0.0.1:5353 --web 127.0.0.1:8053`):
     - `dig @127.0.0.1 -p 5353 hs.fi` -> nopea `NOERROR`, toinen haku `< 1 ms` cachesta.
     - `dig @127.0.0.1 -p 5353 doubleclick.net` -> estetty `0.0.0.0`.
     - 200 rinnakkaista kyselyä `smarterdns`:n läpi `wwan0`:lla -> varmistus, että käytössä on vain 3 pysyvää DoT-TCP-yhteyttä (0 UDP-CGNAT-slottia!).
   - Web-UI:n visuaalinen tarkistus (screenshot + luku) ennen valmistumista.
