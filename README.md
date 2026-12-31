# Ingress Atlas

Ingress Atlas visar rapporterad internettrafik från en UniFi Cloud Gateway Fiber på en lokal karta. Du kan välja de senaste 15 minuterna, 1 timme, 24 timmar, 7 dagar, 14 dagar eller 30 dagar och filtrera på blockerad trafik och trafikflöden. Kartans pulser följer trafikens riktning. Klicka på en kartpunkt eller extern IP för att se händelsens detaljer. Webbpanelen kommer ihåg ditt valda tidsintervall och trafikfilter när sidan laddas om. Alla listor är minimerade när sidan öppnas; klicka på en rubrik för att öppna eller minimera listan. **Senaste händelser** visar 20 rader per sida, och versionsnumret står uppe till vänster.

## Starta på Unraid

Hämta Unraid-mallen en gång i **Unraid Terminal**:

```sh
curl -fL https://raw.githubusercontent.com/Jfb3rg/Ingress-Atlas/main/unraid/ingress-atlas.xml \
  -o /boot/config/plugins/dockerMan/templates-user/my-ingress-atlas.xml
```

1. Öppna **Docker → Add Container** och välj **Ingress-Atlas** under **User Templates**. Ladda om Docker-fliken om mallen inte visas direkt.
2. Ange **UCG Fibers LAN-IP** i fältet **UCG Fibers LAN-IP**. Klicka på **Apply**. Unraid hämtar den färdiga imagen från GitHub Container Registry.
3. Öppna webbpanelen via **WebUI** i containerns meny. Standardportarna är **8091/TCP** för webbpanelen, **5514/UDP** för syslog och **2055/UDP** för NetFlow (IPFIX).
4. Nya ändringar på `main` byggs och publiceras automatiskt till `ghcr.io/jfb3rg/ingress-atlas:latest` när Docker-testen passerar. Varje sådan ändring får ett nytt versionsnummer (till exempel `0.1.42`), en egen [release](https://github.com/Jfb3rg/Ingress-Atlas/releases) och en image-tagg med samma nummer. På Unraid hittar du imagen via **Docker → Check for Updates → Update** för **Ingress-Atlas**.

Containern sparar SQLite i Docker-volymen `ingress-atlas-data`, så historiken finns kvar efter en imageuppdatering. Standardlagringen är 30 dagar. Om din befintliga mall har **Lagringstid i dagar** satt till 7, ändra värdet till **30** under **Edit → Advanced View**. Historiken fylls på från de händelser som finns kvar. För att hålla databasen liten skrivs händelser i omgångar en gång per sekund, och IPFIX-flöden som är äldre än 24 timmar slås varje timme ihop till en rad per timme och kombination av adresser, port och status. Antalet flöden räknas fortfarande med, men exakt tid inom timmen sparas inte. Ändra gränsen med **Detaljerade flöden i timmar** (`FLOW_DETAIL_HOURS`). Appen städar automatiskt varje timme: händelser äldre än lagringstiden tas bort, liksom UniFi-flöden som bara behövdes för att inte räkna dubbelt, och inlärda enhetsnamn som inte setts på 90 dagar (eller lagringstiden om den är längre). Namn från `DEVICE_NAMES` och `devices.txt` rörs aldrig. En gång per dygn krymps databasfilen om minst en fjärdedel av den är tom plats. Senaste städningen syns i `/health` under `maintenance`. Webbpanelen innehåller IP-adresser och är avsedd för ditt betrodda LAN. Behåll alla tre portarna på LAN-sidan.

Går det inte att skriva till databasen, till exempel för att disken är full, behåller appen upp till 50 000 händelser i minnet och försöker igen var femte sekund. Kön försvinner om containern startas om innan det lyckas. Läget syns i `/health` under `storage`.

### Lösenord till panelen

Välj ett lösenord i fältet **Lösenord till panelen** (`ATLAS_PASSWORD`). Då måste man logga in för att se eller ändra något. Webbläsaren kommer ihåg inloggningen i 30 dagar, och **Logga ut** finns överst i panelen. Utan lösenord är panelen öppen för alla på ditt LAN, och en varning visas överst.

Finns inte fältet i Unraid? Öppna **Docker → Ingress-Atlas → Edit** och välj **Add another Path, Port, Variable, Label or Device**. Sätt **Config Type** till `Variable`, **Key** till `ATLAS_PASSWORD` och **Value** till ditt lösenord. Klicka på **Add** och sedan **Apply**. Glömmer du lösenordet byter du det på samma ställe. Ett nytt lösenord loggar ut alla.

- Efter fem fel lösenord från samma adress måste man vänta, först 30 sekunder och sedan allt längre, högst 15 minuter.
- Med `http://` skickas lösenordet okrypterat över ditt nätverk. Använd ett lösenord som du inte har någon annanstans, och nå panelen utifrån via VPN eller en proxy med HTTPS.
- Utan inloggning svarar `/health` bara `{"ok":true}`. Det räcker för Docker och övervakning. Logga in för att se resten.
- Ett skript eller en brandvägg som hämtar `/api/blocklist.txt` kan använda en egen nyckel, `ATLAS_API_KEY` (minst 16 tecken, till exempel från `openssl rand -hex 24`). Skicka den i huvudet `X-API-Key` eller `Authorization: Bearer`, eller i adressen: `/api/blocklist.txt?period=7d&key=NYCKELN`. Nyckeln ger inte tillgång till något annat.

### Öppna panelen med ett namn

Panelen svarar bara när den öppnas med en IP-adress eller `localhost`. Det hindrar en skadlig webbsida från att nå panelen genom din webbläsare. Vill du använda ett namn, till exempel `tower.local` eller en egen domän via en proxy, lägger du det i variabeln `ALLOWED_HOSTS` (flera namn skiljs med kommatecken). Finns inte fältet i Unraid lägger du till det med **Add another Path, Port, Variable, Label or Device**, **Config Type** `Variable` och **Key** `ALLOWED_HOSTS`. Välj också ett lösenord om panelen ska kunna nås utifrån, och använd HTTPS.

### Lägg till NetFlow-porten i en äldre installation

Om du uppdaterar en redan installerad container, välj **Docker → Ingress-Atlas → Edit → Add another Path, Port, Variable, Label or Device** och lägg till **Port**. Sätt **Container Port** och **Host Port** till **2055** och välj **UDP**. Klicka på **Save** och sedan **Apply**.

## Ställ in loggar från UCG Fiber

1. Öppna **Network** på UCG Fiber och klicka på kugghjulet för **Settings**.
   - **Brandväggens trafikloggar** finns under **CyberSecure → Traffic Logging → Activity Logging (Syslog) → SIEM Server**.
   - Under **Contents → Edit**, bocka först i **Gateway**. Då går det att välja **Firewall Default Policy**, som annars är grå. Välj den och **Security Detections**. Låt **Netconsole** och **Debug Logs** vara av.
   - Skapa inte en egen blockregel från **External** till **Internal** för att få loggar. Den stoppar även svaren på din egen trafik. Standardreglerna loggas redan via **Firewall Default Policy**.
   - **Säkerhetshändelser i CEF** kan även skickas från **Control Plane → Integrations → Activity Logging (Syslog) → SIEM Server**. På vissa versioner heter avsnittet **System Logging / SIEM**. [Menyvägar på UCG Fiber](https://docs.securityonion.net/en/3/dev/unifi/#configure-unifi) · [Ubiquitis SIEM-dokumentation](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs-SIEM-Integration)
2. Ange **Unraids LAN-IP** och syslogporten som UDP. Tryck **Apply Changes**.
3. För enskilda befintliga blockregler mellan **External** och **Gateway** eller **Internal**, kontrollera att loggning är aktiv där du vill se händelser. Appen visar händelser som UCG exporterar. [Ubiquitis dokumentation om zonbaserad brandvägg](https://help.ui.com/hc/en-us/articles/115003173168-Zone-Based-Firewalls-in-UniFi)
4. För bredare trafikvisning, aktivera **NetFlow (IPFIX)** på samma **CyberSecure → Traffic Logging**-sida. Ange Unraids LAN-IP och port **2055** som standard. UCG Fiber skickar ett urval av flöden. Syslog används fortsatt för brandväggs- och IPS-händelser. [Ubiquitis dokumentation om trafikloggning](https://help.ui.com/hc/en-us/articles/32201256219799-Traffic-Flows-and-Traffic-Logging-in-UniFi-Network)
5. Öppna `/health` på webbpanelen. `received` och `stored` gäller syslog. `flowPackets` och `flowEvents` visar mottagna IPFIX-paket respektive sparade flöden sedan appstart. Om `received` ökar men `stored` står still, öppna `/debug/syslog`. Där visas de tio senaste syslograderna som innehåller trafikadresser (`src=`/`SRC=`) men som appen inte kunde tolka. Systemloggar och routinghändelser visas inte där. Sidan sparar inget på disk.

## Hämta blockeringar direkt från UniFi (rekommenderas)

Syslog och NetFlow från UCG Fiber säger sällan om trafik blockerades. UniFi själv vet det och visar det under **Insights → Flows**. Med en API-nyckel hämtar appen de blockerade flödena därifrån varje minut och visar dem som **Blockerat**, med antal träffar och regelnamn eller IPS-signatur. Efter start hämtas historiken bakåt i hela sparperioden (`RETENTION_DAYS`, standard 30 dagar). Den hämtas en bit i taget, ett dygn per hämtning med de nyaste först (30 dagar tar alltså ungefär en halvtimme), så att gatewayen inte belastas. Hur långt bakåt det faktiskt finns data beror på hur länge UniFi själv sparar sina flöden. Samma flöde räknas aldrig två gånger, inte heller efter en omstart.

1. Öppna **Network** på UCG Fiber, klicka på kugghjulet för **Settings** och gå till **Control Plane → Integrations**.
2. Klicka **Create API Key**, ge den ett namn som *Ingress Atlas* och kopiera nyckeln. Den visas bara en gång.
3. Öppna containern i Unraid (**Docker → Ingress-Atlas → Edit**) och klistra in nyckeln i fältet **UniFi API-nyckel**. Tryck **Apply**.

   Finns inte fältet? Unraid lägger inte till nya fält i en container som redan är installerad. Lägg då till det själv:
   1. Längst ner på Edit-sidan, klicka **Add another Path, Port, Variable, Label or Device**.
   2. **Config Type**: `Variable`. **Name**: `UniFi API-nyckel`. **Key**: `UNIFI_API_KEY`. **Value**: klistra in nyckeln. Sätt gärna **Password Mask** till `Yes`.
   3. Klicka **Add** och sedan **Apply**.

   Adressen behövs inte: appen använder `https://` + värdet i `GATEWAY_IP`. Bara om UniFi nås på en annan adress lägger du till en variabel till på samma sätt med **Key** `UNIFI_URL` och till exempel **Value** `https://192.168.1.1`.

Appen ansluter till `https://<GATEWAY_IP>` och godtar gatewayens självsignerade certifikat. Andra adresser kan anges i `UNIFI_URL`. `UNIFI_SITE` är `default` om du inte har flera siter, och `UNIFI_POLL_SECONDS` styr hur ofta appen hämtar (standard 60). Sätt `UNIFI_VERIFY_TLS=1` om gatewayen har ett riktigt certifikat.

Läget visas längst ner i panelen och i `/health` under `unifiApi`. `/debug/unifi` visar en rå rad från UniFi om något ser fel ut. Nyckeln visas aldrig där. Ta bort nyckeln i UniFi när du vill stänga av åtkomsten.

## Värsta angripare och blocklista

Under kartan listas de externa adresser, länder och portar som gett IPS-larm eller blockerats under vald period. Adresser med flest IPS-larm står först. **Kopiera** bredvid en adress kopierar den, och **Kopiera blocklista** kopierar alla adresser i perioden, en per rad (eller med komma). Samma lista finns som text på `/api/blocklist.txt?period=24h` (perioder: `15m`, `1h`, `24h`, `7d`, `14d`, `30d`), till exempel för en IP-grupp i UniFi eller ett skript.

**Sena svar räknas inte som angrepp.** När du surfar svarar webbservern från sin egen port, oftast 443. Kommer svaret efter att anslutningen har stängts blockerar gatewayen det, fast det inte är ett angrepp. Inkommande blockeringar från en port under 1024 till en tillfällig port (32768 eller högre) visas därför som **Sent svar** och räknas inte bland blockeringar, angripare, trender, aviseringar eller i den automatiska spärren. IPS-larm räknas alltid. Händelser som sparades före version 0.1.44 ändras inte utan försvinner när de blir för gamla.

## Automatisk spärr i UniFi

Panelen **Automatisk spärr i UniFi** har två reglage som båda är av från början. De kräver `UNIFI_API_KEY`, skapad av en administratör som får ändra i Network, och UniFi Network 10 eller senare.

- **Spärra värsta angriparna** lägger adresser med minst 10 inkommande blockeringar eller IPS-larm de senaste 7 dagarna i IP-listan *Ingress Atlas angripare* och skapar blockregler för den. En adress som varit tyst i 7 dagar tas bort igen.
- **Spärra även angriparnas länder** spärrar länder med minst 3 sådana adresser. Sverige spärras aldrig. NL, DE och US är också undantagna från början: många Usenet-leverantörer finns där, och Let's Encrypt förnyar certifikat från USA. Listan ändras i panelen. Den som ska nå dina tjänster från ett spärrat land kommer inte in.

Panelen visar vad som skulle spärras innan du slår på något. Listan och länderna uppdateras var femte minut. När ett reglage slås av tas dess regler bort ur UniFi. IP-listan ligger kvar men gör inget utan regel.

Reglerna gäller bara trafik från zonen **External**, bara utpekade adresser eller länder och bara **nya** anslutningar. Svar på det du själv öppnar släpps alltså igenom, även från ett spärrat land. Varje regel skapas avstängd, läses tillbaka och kontrolleras innan den slås på. Appen ändrar eller tar bara bort regler som den själv har skapat, men lägger sina regler först i ordningen. Svenska adresser, adresser med okänt land, IPv6-adresser och adresserna i `EXCLUDED_IPS` och `WAN_DESTINATIONS` spärras inte.

Pausar du en av reglerna i UniFi förblir den pausad. `AUTOBLOCK=0` är ett nödstopp som håller allt avstängt och tar bort reglerna. Övriga variabler: `AUTOBLOCK_MIN_HITS`, `AUTOBLOCK_DAYS`, `AUTOBLOCK_MAX`, `AUTOBLOCK_COUNTRY_MIN` och `AUTOBLOCK_ALLOW_COUNTRIES`. Läget finns i `/health` under `autoblock` och på `/api/autoblock`. Utan `ATLAS_PASSWORD` kan alla på ditt LAN ändra reglagen.

## Trender och angrepp per land

Panelen **Trender** jämför blockeringar och IPS-larm under vald period med perioden innan, till exempel de senaste 7 dagarna mot veckan innan. Den visar antal angrepp, IPS-larm, angripande adresser (och hur många som är nya) och länder, ett diagram där perioden innan ligger som en streckad linje, och vilka länder som ökar eller minskar. Med standardlagringen på 30 dagar går det att jämföra upp till 14 dagar; för 30 dagar mot 30 dagar behöver `RETENTION_DAYS` vara minst 60. Samma data finns som JSON på `/api/trends?period=7d`.

Ovanför världskartan kan du växla till **Angrepp per land**. Då visas en cirkel per land, större ju fler angrepp, med en linje hem. Klicka på en cirkel för siffrorna och jämförelsen med perioden innan.

## Pushaviseringar till mobilen

Appen kan skicka en avisering till din telefon via [ntfy](https://ntfy.sh), en gratis app för iPhone och Android. Det är av tills du fyller i ett ämne.

1. Installera **ntfy** från App Store eller Google Play.
2. Hitta på ett långt, svårgissat ämnesnamn, till exempel `atlas-k7Pq2xR9mW`. Ämnet fungerar som ett lösenord: den som känner till det kan läsa dina aviseringar.
3. Tryck på **+** i ntfy-appen, skriv in ämnet och tryck **Subscribe**. Låt servern vara `ntfy.sh`.
4. I Unraid: **Docker → Ingress-Atlas → Edit**, fyll i samma namn i **ntfy-ämne (pushaviseringar)** och tryck **Apply**.
5. Efter omstarten kommer aviseringen **Ingress Atlas är igång**. Då fungerar det. `/health` visar under `notifications` hur många som skickats och eventuellt senaste fel.

Du får en avisering när:

- **ett IPS-larm** kommer in från UniFi (signatur, adress, land och mål), och
- **samma adress försöker många gånger på kort tid**: som standard 20 blockerade försök eller IPS-larm inom 10 minuter, och
- **en enhet hemma laddar upp mycket på kort tid**: som standard minst 2 000 MB (2 GB) inom 60 minuter, enligt IPFIX-flödena. Ändra gränsen med `NOTIFY_UPLOAD_MB` och `NOTIFY_UPLOAD_MINUTES`; `NOTIFY_UPLOAD_MB=0` stänger av larmet. En NAS som säkerhetskopierar till molnet kan behöva en högre gräns.

För att det aldrig ska bli spam skickas samma larm från samma adress högst en gång i timmen, och totalt högst 10 aviseringar per timme. Larm som hålls tillbaka räknas och nämns i nästa avisering. Gränserna ändras under **Advanced View** (`NOTIFY_SCAN_COUNT`, `NOTIFY_SCAN_MINUTES`, `NOTIFY_UPLOAD_MB`, `NOTIFY_UPLOAD_MINUTES`, `NOTIFY_COOLDOWN_MINUTES`, `NOTIFY_MAX_PER_HOUR`). Kör du en egen ntfy-server, ange den i `NTFY_URL` och vid behov en token i `NTFY_TOKEN`. Inga aviseringar skickas i demoläget.

Om något är fel med ntfy-inställningarna, eller om ntfy inte går att nå, startar appen ändå. Aviseringarna stängs då bara av, och felet syns i `/health` under `notifications.lastError` och i containerns logg. Skriv gärna ämnet för hand i stället för att kopiera det, eftersom kopierad text kan få osynliga tecken eller ett långt streck (–) i stället för bindestreck (-). Appen tvättar bort sådana tecken, men ntfy-appen i telefonen gör det inte. Använd bara a–z, A–Z, siffror, - och _ (inte å, ä, ö).

## CrowdSec-spärrar

Kör du [CrowdSec](https://www.crowdsec.net) kan panelen **CrowdSec-spärrar** visa samma sak som `cscli decisions list`: vilka IP-adresser CrowdSec spärrar just nu, varför, hur länge, från vilket land och om adressen redan har synts i din trafik. Den har tre flikar: **Egna** (det din CrowdSec har stoppat själv, plus manuella spärrar), **Har besökt dig** (spärrade adresser som också finns i Ingress Atlas historik) och **Gemenskapens lista** (CrowdSecs delade blocklista). Adresser som CrowdSec spärrar får också en märkning i **Värsta angripare** och i detaljvyn. Ingress Atlas läser bara; den ändrar inga spärrar.

1. Öppna Unraids terminal (ikonen **>_** uppe till höger) och kör:

   ```sh
   docker exec crowdsec cscli bouncers add ingress-atlas
   ```

   Kopiera den långa nyckeln som skrivs ut. Den visas bara en gång.
2. **Docker → Ingress-Atlas → Edit**. Fyll i **CrowdSec-adress** med `http://UNRAIDS-IP:8081` (Unraids egen IP och CrowdSecs LAPI-port) och klistra in nyckeln i **CrowdSec API-nyckel**. Tryck **Apply**.

Felaktiga CrowdSec-inställningar stoppar aldrig appen; panelen visar då vad som är fel, och samma text finns i `/health` under `crowdsec.lastError`. Använd en egen nyckel för Ingress Atlas, inte bouncerns, eftersom varje nyckel håller reda på vad den redan har hämtat. Variabler: `CROWDSEC_URL`, `CROWDSEC_API_KEY`, `CROWDSEC_POLL_SECONDS` (standard 60). JSON finns på `/api/crowdsec`.

## Docker Compose

Compose är ett alternativ till Unraid-mallen. Kopiera `compose.yaml` och `.env.example` från repot till samma katalog.

```sh
cp -n .env.example .env
mkdir -p geo
```

Sätt `GATEWAY_IP` till UCG Fibers LAN-IP och `ATLAS_BIND_IP` till Docker-värdens LAN-IP i `.env`. Lägg API-nyckeln från UniFi i `UNIFI_API_KEY` för att hämta blockeringar. Kör `docker compose up -d`. Uppdatera med `docker compose pull && docker compose up -d`.

## Geodata

Docker-imagen innehåller **DB-IP City Lite** och **DB-IP ASN Lite** och gör IP-uppslagen lokalt. När uppslag är tillgängliga visar den både kartpunkter och nätorganisationer. [Geodata och licens](GEO-DATA.md)

Om du vill använda **GeoLite2 City** i stället, lägg `GeoLite2-City.mmdb` i mappen som mappas till `/geo`. Du kan också lägga till `GeoLite2-ASN.mmdb` för nätägare. I Unraid-mallen är standardmappen `/mnt/user/appdata/ingress-atlas/geo`. Starta om containern efter ändringen.

`HOME_LAT` och `HOME_LON` styr kartans målpunkt. Default är en ungefärlig markör i Sverige. `EXCLUDED_IPS` kan innehålla egna publika IP-adresser eller CIDR, till exempel en VPN-utgång.

## Enheter hemma

Panelen **Enheter hemma** visar vilka länder varje enhet i hemmet har trafik med, och hur mycket av den som blockerades. Med `UNIFI_API_KEY` hämtas namnen automatiskt från UniFis klientlista var tionde minut, samma namn som du ser under **Client Devices** i UniFi. Annars tas de ur UniFi-loggen (klientens alias eller namnet i meddelandet). Namnen sparas, så att de finns kvar även för IPFIX-flöden från samma IP-adress. Saknas ett namn visas IP-adressen.

Med knappen **Datamängd** sorteras enheterna efter hur mycket data de skickat och tagit emot, med ↑ uppladdat och ↓ nedladdat. Siffrorna kommer från byteräknarna i NetFlow (IPFIX) och sparas även när gamla flöden slås ihop per timme. Brandväggs- och IPS-händelser från syslog har ingen datamängd. Om gatewayen bara exporterar ett urval av flöden blir summorna lägre än den verkliga trafiken, men de räcker för att se vilka enheter som drar mest. Data räknas från och med den version som införde funktionen; äldre historik visar 0 B. Detaljvyn för en enhet visar datamängd totalt, per dag och per extern adress.

Du kan själv namnge enheter, och dina namn går före UniFis:

- Lägg filen `devices.txt` i geo-mappen (på Unraid `/mnt/user/appdata/ingress-atlas/geo`), en enhet per rad, till exempel `192.168.1.20=Johans laptop`. Ändringar läses in inom en halv minut utan omstart.
- Eller sätt variabeln `DEVICE_NAMES`, till exempel `192.168.1.20=Laptop;192.168.1.31=Mobil`.

## Vilka loggar som visas

**All trafik** visar de inkommande och utgående internetflöden och brandväggshändelser som UCG exporterar och appen kan tolka. **Blockerat** kräver ett beslut i exporten eller från UniFi API. NetFlow (IPFIX) säger inte om trafiken släpptes igenom, så de flödena visas som **Trafikflöde**. Flöden enbart mellan interna adresser hoppas över. Riktningen härleds från adresserna, WAN-regeln och vid behov `WAN_INTERFACES` eller `WAN_DESTINATIONS`. För routade publika nät kan du lägga in din WAN-adress eller ditt IPv6-prefix i `WAN_DESTINATIONS`.

Blockeringarna omfattar händelser som gatewayen skickar med loggningen aktiverad, och blockerade flöden från UniFi när `UNIFI_API_KEY` är satt. Detaljer som destinationsport och IPS-signatur visas när loggen innehåller dem. Tabellen använder appens mottagningstid.

## Demo och snabbtest

Sätt `DEMO_MODE=1` i Unraid-mallens demoläge och klicka **Apply**. Med Compose kan du sätta `DEMO_MODE=1` i `.env` och köra `docker compose up -d`. Appen visar märkta exempelhändelser från minnet. Byt tillbaka till `DEMO_MODE=0` när du vill använda riktiga loggar.

Med Node.js 24 går det även att köra `node --test` och starta demon direkt med `DEMO_MODE=1 node server.mjs` i ett POSIX-skal.

Kartunderlag: [Natural Earth](https://www.naturalearthdata.com/about/terms-of-use/).

## License

Ingress Atlas släpps under [MIT-licensen](LICENSE).
