# Pokaz na żywo: ESP32 → MQTT/TLS → brama PQC → Home Assistant

## Przygotowanie (raz, przed pokazem)

1. Hotspot Windows włączony, **oszczędzanie energii hotspotu wyłączone** (inaczej sam się wyłącza).
2. Laptop ma internet (ESP32 synchronizuje zegar przez NTP; bez tego brama odrzuci `hello`).
3. Docker Desktop uruchomiony, potem:
   ```powershell
   .\scripts\demo_check.ps1
   ```
   Wszystkie pozycje OK, w tym „HA zalogowany do brokera". Raspberry Pi **wyłączone** (ma tę samą
   tożsamość `sensor-01` co ESP32).
4. Przeglądarka: `http://localhost:8123` → pasek boczny **MQTT + PQC**.

## Przebieg (2–3 min)

| Krok | Polecenie | Co widać |
|---|---|---|
| 1. Start czujnika | `python firmware\demo_console.py --port COM6` | Wi-Fi, NTP, TLS, potem `sesja ml-kem-768 zestawiona: handshake ~70 ms` i odczyty co 3 s. W HA zmienia się temperatura. |
| 2. Co widzi broker | `docker compose run --rm attacks python -m pqc_iot.attacks --mode sniff` | Tylko metadane i szyfrogram, bez temperatury. |
| 3. Zmiana algorytmu | klawisze `3`, `1`, `2` w konsoli | Nowy handshake: HQC ~740 ms (ok. 6,5 KB danych KEM), X25519 ~80 ms, ML-KEM ~70 ms; HA → „Algorytm". Odczyty dalej ~20 ms. |
| 4. Atak: zmiana bitu | `docker compose run --rm attacks python -m pqc_iot.attacks --mode tamper` | Brama: `Rejected packet: InvalidTag`, w HA licznik odrzuceń +1, odczyty płyną dalej. |
| 5. Atak: powtórzenie | `... --mode replay` | Brama: `Rejected packet: ProtocolError` (numer sekwencji), licznik +1. |
| Koniec | `q` w konsoli | ESP32 resetuje się do stanu READY i nic nie wysyła. |

Log bramy na żywo (drugie okno): `docker compose logs -f --no-log-prefix gateway`.

## Plan B

- Cały scenariusz automatycznie, z zapisem logu:
  `python firmware\demo_capture.py --port COM6 --out results\demo\demo-log.txt`.
- Nagrany log z próby: [demo-log-2026-12-06.txt](demo-log-2026-12-06.txt); zrzuty ekranu w slajdach.
- ESP32 nie łączy się z Wi-Fi: zbliż go do laptopa (słaby sygnał -80 dBm), naciśnij EN, uruchom
  konsolę ponownie.

## Co dzieje się po naciśnięciu 1/2/3

Firmware kończy bieżącą sesję i wykonuje nowy, pełny handshake wybranym KEM: `hello` (HMAC) →
brama generuje parę kluczy i wysyła `offer` z kluczem publicznym → ESP32 enkapsuluje sekret i odsyła
`exchange` z szyfrogramem KEM → obie strony wyprowadzają HKDF-SHA256 nowe klucze AES-256-GCM →
`ready`. Kolejne odczyty są szyfrowane nowym kluczem; numer sekwencji startuje od 1. Różnica między
algorytmami jest widoczna tylko w handshake'u (czas, rozmiar wiadomości, pamięć); odczyty mają ten
sam koszt, bo zawsze szyfruje je AES-256-GCM.
