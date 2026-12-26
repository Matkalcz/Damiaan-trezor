# Damiaanův trezor

Zamčené obnovovací balíky osobního asistenta. Bez hesla jsou nečitelné.

# Když starý počítač zmizel — návod

Potřebuješ **jen svoje heslo k obnově**. Nic jiného (žádné klíče, žádné přihlášení).

## 1. Kde bude Damiaan bydlet

Damiaan musí běžet nonstop na **počítači s Windows**. Na půjčeném počítači ho
neinstaluj — půjčený slouží jen k tomu, aby ses dostal k tomu novému.

- **Máš nový počítač s Windows?** Jdi na krok 2 přímo u něj.
- **Nemáš?** Pronajmi si server v cloudu s **Windows Server 2025** (aspoň 4 jádra
  a 16 GB paměti). Poskytovatel ti dá adresu, jméno a heslo. Z půjčeného počítače
  se k němu připoj **Vzdálenou plochou** (ve Windows „Připojení ke vzdálené ploše“,
  na Macu aplikace „Windows App“) a krok 2 udělej tam.

## 2. Jeden řádek

Na novém stroji: klikni pravým tlačítkem na **Start → Terminál (správce)**
(nebo „Windows PowerShell (správce)“), vlož tenhle řádek a stiskni Enter:

```powershell
irm https://raw.githubusercontent.com/Matkalcz/Damiaan-trezor/main/obnov.ps1 | iex
```

Až se zeptá, napiš **svoje heslo k obnově** (velikost písmen nevadí). Pak čekej —
celé to trvá asi půl hodiny až hodinu. Když něco spadne, pusť stejný řádek znovu.

## 3. Hotovo

- Damiaan v telefonu i v Telegramu funguje jako dřív, se vší pamětí a se všemi
  přístupy ke službám. Ztratí se jen to, co se stalo od poslední noční zálohy.
- Starý počítač se sám vyřadí: jakmile se připojí k internetu, Damiaan na něm
  vypne sám sebe a smaže svoje data.
- Až budeš mít zase Clauda, napiš mu: **„Damiaan je obnovený na novém stroji,
  zneplatni staré klíče a dodělej zbytek.“** Zbytek je jeho práce.

## 4. Aplikace Damiaan v telefonu

Adresa zůstává stejná: **https://damiaan.cloud**. Aplikace, kterou už v telefonu
máš, funguje dál sama — nic neinstaluj znovu. Dědic se přihlásí stejně: na
svém telefonu otevře adresu a napíše heslo k obnově.

Nový telefon (nebo aplikace zmizela):

1. Otevři **https://damiaan.cloud** — na Androidu v Chromu, na iPhonu v Safari.
2. Napiš **svoje heslo k obnově** — stejné jako výš. Na každém zařízení se
   ptá jen jednou. (Kdyby se místo toho ukázala přihlašovací stránka Cloudflare,
   přihlas se účtem Cloudflare ze správce hesel.)
3. Nainstaluj aplikaci:
   - **Android (Chrome):** menu ⋮ vpravo nahoře → **Instalovat aplikaci**
     (nebo „Přidat na plochu“) → Instalovat.
   - **iPhone (Safari):** tlačítko Sdílet (čtverec se šipkou) → **Přidat na plochu** → Přidat.
4. Otevři Damiaana z ikony na ploše a klepni na **zvoneček** → Povolit oznámení.

## Obnova řízená Claudem z jiného počítače

Když u sebe máš počítač s Claudem, který Damiaana zná: na novém stroji místo
řádku z kroku 2 vlož

```powershell
irm https://raw.githubusercontent.com/Matkalcz/Damiaan-trezor/main/pripoj.ps1 | iex
```

a větu, kterou vypíše, napiš Claudovi. Heslo zadáš jen jednou, v okně u Clauda.

## Co tu je

- `zalohy/<čas>/trezor.bin.001…` — díly balíku (AES-256-GCM)
- `klic-obnovy.json` — klíč k balíkům zamčený heslem (scrypt, 1 GiB na pokus)
- `posledni.json`, `obnov.ps1`, `trezor.py` — co obnova stahuje bez přihlášení
- `pripoj.ps1`, `pristup.pub` — zpřístupnění nového stroje Claudovi (jen tyto veřejné klíče)
- větev `vyrazene` — seznam vyřazených strojů; stroj, který se tam najde, se sám vypne a smaže
