# Ingress Atlas

Ingress Atlas visar blockerad inkommande trafik från en UniFi Cloud Gateway Fiber på en lokal karta. Webbpanelen visar de senaste 15 minuterna, 1 timme eller 24 timmar, med topplistor och detaljer per händelse. Brandväggs- och IPS-blockeringar har egna markeringar.

## Starta på Unraid

Hämta Unraid-mallen en gång i **Unraid Terminal**:

```sh
curl -fL https://raw.githubusercontent.com/Jfb3rg/Ingress-Atlas/main/unraid/ingress-atlas.xml \
  -o /boot/config/plugins/dockerMan/templates-user/my-ingress-atlas.xml
```

1. Öppna **Docker → Add Container** och välj **Ingress-Atlas** under **User Templates**. Ladda om Docker-fliken om mallen inte visas direkt.
2. Ange **UCG Fibers LAN-IP** i fältet **UCG Fibers LAN-IP**. Klicka på **Apply**. Unraid hämtar den färdiga imagen från GitHub Container Registry.
3. Öppna webbpanelen via **WebUI** i containerns meny. Standardporten är **8091/TCP**. Standardporten för syslog är **5514/UDP**. Välj andra portnummer om de redan används.
4. Använd **Check for Updates** på Docker-fliken för att hämta nya versioner.

Containern sparar SQLite i Docker-volymen `ingress-atlas-data`. Standardlagringen är sju dagar. Webbpanelen innehåller IP-adresser och är avsedd för ditt betrodda LAN. Behåll webb- och syslogportarna på LAN-sidan.

## Ställ in loggar från UCG Fiber

1. Öppna **Network** på UCG Fiber och klicka på kugghjulet för **Settings**.
   - **Brandväggens trafikloggar** finns under **CyberSecure → Traffic Logging → Activity Logging (Syslog) → SIEM Server**.
   - Under **Contents → Edit**, välj **Firewall Default Policy** och **Security Detections** när de finns. Kontrollera att **Gateway** är vald om din version visar det som ett eget val. Låt **Netconsole** och **Debug Logs** vara av.
   - **Säkerhetshändelser i CEF** kan även skickas från **Control Plane → Integrations → Activity Logging (Syslog) → SIEM Server**. På vissa versioner heter avsnittet **System Logging / SIEM**. [Menyvägar på UCG Fiber](https://docs.securityonion.net/en/3/dev/unifi/#configure-unifi) · [Ubiquitis SIEM-dokumentation](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs-SIEM-Integration)
2. Ange **Unraids LAN-IP** och syslogporten som UDP. Tryck **Apply Changes**.
3. För enskilda befintliga blockregler mellan **External** och **Gateway** eller **Internal**, kontrollera att loggning är aktiv där du vill se händelser. Appen visar händelser som UCG exporterar. [Ubiquitis dokumentation om zonbaserad brandvägg](https://help.ui.com/hc/en-us/articles/115003173168-Zone-Based-Firewalls-in-UniFi)
4. Öppna `/health` på webbpanelen. `received` räknar UDP-paket från gatewayen och `stored` räknar sparade händelser sedan senaste appstart. Om `received` ökar men `stored` är noll kan det bero på loggtyp, saknade käll-/destinationsuppgifter eller inkommande trafikfilter. En avidentifierad loggrad räcker för att undersöka formatet.

## Docker Compose

Compose är ett alternativ till Unraid-mallen. Kopiera `compose.yaml` och `.env.example` från repot till samma katalog.

```sh
cp -n .env.example .env
mkdir -p geo
```

Sätt `GATEWAY_IP` till UCG Fibers LAN-IP och `ATLAS_BIND_IP` till Docker-värdens LAN-IP i `.env`. Kör `docker compose up -d`. Uppdatera med `docker compose pull && docker compose up -d`.

## Geodata

Hämta **GeoLite2 City** och gärna **GeoLite2 ASN** från MaxMind. Packa upp `GeoLite2-City.mmdb` och `GeoLite2-ASN.mmdb` i den katalog som mappas till `/geo` och ge containern läsrättighet. Standard i Unraid-mallen är `/mnt/user/appdata/ingress-atlas/geo` och i Compose är den `geo/` bredvid `compose.yaml`. Starta om containern. GeoLite City krävs för kartpunkter. Appen sparar även loggar utan GeoLite, och nya händelser får platsdata när databaserna är på plats. Klassificeringen och IP-uppslagen körs lokalt. En ungefärlig plats representerar källans nätadress. [MaxMind GeoLite](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/)

`HOME_LAT` och `HOME_LON` styr kartans målpunkt. Default är en ungefärlig markör i Sverige. `EXCLUDED_IPS` kan innehålla egna publika IP-adresser eller CIDR, till exempel en VPN-utgång.

## Vilka loggar som visas

Mottagaren läser UniFi CEF för **Blocked by Firewall** och **Threat Detected and Blocked**, samt textloggar för nätverksfilter med en explicit deny- eller reject-regel. Källan måste vara publik. Riktningen härleds från WAN-regeln, matchande `WAN_INTERFACES` eller `WAN_DESTINATIONS`, eller från en CEF-händelse med publik källa och icke-publik destination. För allmänt routade publika mål kan `WAN_DESTINATIONS` behöva innehålla din WAN-adress eller ditt IPv6-prefix. Loggar med otillräckliga uppgifter hoppas över.

Blockeringarna omfattar händelser som gatewayen skickar med loggningen aktiverad. Detaljer som destinationsport och IPS-signatur visas när loggen innehåller dem. Tabellen använder appens mottagningstid.

## Demo och snabbtest

Sätt `DEMO_MODE=1` i Unraid-mallens demoläge och klicka **Apply**. Med Compose kan du sätta `DEMO_MODE=1` i `.env` och köra `docker compose up -d`. Appen visar märkta exempelhändelser från minnet. Byt tillbaka till `DEMO_MODE=0` när du vill använda riktiga loggar.

Med Node.js 24 går det även att köra `node --test` och starta demon direkt med `DEMO_MODE=1 node server.mjs` i ett POSIX-skal.

Kartunderlag: [Natural Earth](https://www.naturalearthdata.com/about/terms-of-use/).

## License

Ingress Atlas släpps under [MIT-licensen](LICENSE).
