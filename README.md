# Ingress Atlas

Ingress Atlas visar blockerad inkommande trafik från en UniFi Cloud Gateway Fiber på en lokal karta. Webbpanelen visar de senaste 15 minuterna, 1 timme eller 24 timmar, med topplistor och detaljer per händelse. Brandväggs- och IPS-blockeringar har egna markeringar.

## Starta på Unraid

Hämta repot till en plats på en Unraid-share där Docker Compose är tillgängligt.

```sh
git clone https://github.com/Jfb3rg/Ingress-Atlas.git
cd Ingress-Atlas
cp .env.example .env
mkdir -p geo
```

1. Öppna `.env`. Sätt `GATEWAY_IP` till **UCG Fibers LAN-IP** och `ATLAS_BIND_IP` till **Unraids LAN-IP**. Standardportarna är TCP 8080 för webbpanelen och UDP 5514 för syslog. Välj andra portnummer om de redan används.
2. Kör `docker compose up -d --build` och öppna `http://<Unraids-LAN-IP>:8080`. Med demo påslagen kan du prova webbpanelen innan du konfigurerar routern.
3. Öppna **Network** på UCG Fiber och klicka på kugghjulet för **Settings**. Ställ in loggexport till Unraids LAN-IP och den externa syslogporten (`5514` som standard). Välj **UDP** om ett protokollval visas och tryck **Apply Changes**.
   - **Brandväggens trafikloggar** finns under **Settings → CyberSecure → Traffic Logging → Activity Logging (Syslog) → SIEM Server**.
   - **Säkerhetshändelser i CEF**, inklusive IPS-blockeringar, finns under **Settings → Control Plane → Integrations → Activity Logging (Syslog) → SIEM Server**. På vissa versioner heter avsnittet **System Logging / SIEM**. Välj **Security Detections** om kategorin finns. Båda loggtyperna kan skickas till samma UDP-port i Ingress Atlas. [Menyvägar på UCG Fiber](https://docs.securityonion.net/en/3/dev/unifi/#configure-unifi) · [Ubiquitis SIEM-dokumentation](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs-SIEM-Integration)
4. Om din version erbjuder **Firewall Default Policy** bland loggkategorierna kan du aktivera den. För enskilda befintliga blockregler mellan **External** och **Gateway** eller **Internal**, kontrollera att loggning är aktiv där du vill se händelser. Appen visar händelser som UCG exporterar. [Ubiquitis dokumentation om zonbaserad brandvägg](https://help.ui.com/hc/en-us/articles/115003173168-Zone-Based-Firewalls-in-UniFi)
5. Öppna `/health` på webbpanelen. `received` räknar UDP-paket från gatewayen och `stored` räknar mottagna, sparade händelser sedan senaste appstart. Om `received` ökar men `stored` är noll kan det bero på loggtyp, saknade käll-/destinationsuppgifter eller inkommande trafikfilter. En avidentifierad loggrad räcker för att undersöka formatet.

Webbpanelen innehåller IP-adresser och är avsedd för ditt betrodda LAN. Behåll webb- och syslogportarna på LAN-sidan. SQLite sparas i Docker-volymen `atlas-data` mellan omstarter. Standardlagringen är sju dagar. Kör `docker compose up -d --build` efter ändringar i `.env` eller koden.

## Geodata

Hämta **GeoLite2 City** och gärna **GeoLite2 ASN** från MaxMind. Packa upp `GeoLite2-City.mmdb` och `GeoLite2-ASN.mmdb` i katalogen `geo/`, ge containern läsrättighet och kör `docker compose restart`. GeoLite City krävs för kartpunkter. Appen sparar även loggar utan GeoLite, och nya händelser får platsdata när databaserna är på plats. Klassificeringen och IP-uppslagen körs lokalt. En ungefärlig plats representerar källans nätadress. [MaxMind GeoLite](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/)

`HOME_LAT` och `HOME_LON` styr kartans målpunkt. Default är en ungefärlig markör i Sverige. `EXCLUDED_IPS` kan innehålla egna publika IP-adresser eller CIDR, till exempel en VPN-utgång.

## Vilka loggar som visas

Mottagaren läser UniFi CEF för **Blocked by Firewall** och **Threat Detected and Blocked**, samt textloggar för nätverksfilter med en explicit deny- eller reject-regel. Källan måste vara publik. Riktningen härleds från WAN-regeln, matchande `WAN_INTERFACES` eller `WAN_DESTINATIONS`, eller från en CEF-händelse med publik källa och icke-publik destination. För allmänt routade publika mål kan `WAN_DESTINATIONS` behöva innehålla din WAN-adress eller ditt IPv6-prefix. Loggar med otillräckliga uppgifter hoppas över.

Blockeringarna omfattar händelser som gatewayen skickar med loggningen aktiverad. Detaljer som destinationsport och IPS-signatur visas när loggen innehåller dem. Tabellen använder appens mottagningstid.

## Demo och snabbtest

Sätt `DEMO_MODE=1` i `.env` och kör `docker compose up -d --build`. Appen visar märkta exempelhändelser från minnet. Byt tillbaka till `DEMO_MODE=0` när du vill använda riktiga loggar.

Med Node.js 24 går det även att köra `node --test` och starta demon direkt med `DEMO_MODE=1 node server.mjs` i ett POSIX-skal.

Kartunderlag: [Natural Earth](https://www.naturalearthdata.com/about/terms-of-use/).

## License

Ingress Atlas släpps under [MIT-licensen](LICENSE).
