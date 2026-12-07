# Wyniki sprzętowe, optymalizacje i wybór scenariusza (6 grudnia 2026)

Liczby to mediany, o ile nie zaznaczono inaczej. Surowe dane w `results/`:
`crypto-pc.csv`, `crypto-pi.csv` (benchmark Python), `esp32-kem-v2.csv`, `esp32-kem-hqc-static.csv`
(benchmark ESP32), `esp32-final.csv`, `esp32-final-hqc-static.csv`, `pi-final/` (serie końcowe).

## Stanowisko

| Element | Konfiguracja |
|---|---|
| Laptop | Mosquitto, brama i Home Assistant w Docker Desktop (WSL2, x86_64); hotspot Wi-Fi 192.168.137.1 |
| Raspberry Pi 4B | 4 GB, Debian 13 aarch64, Python 3.13, 1,8 GHz, bez dławienia termicznego |
| ESP32 | ESP32-D0WD-V3 rev 3.1, 240 MHz, 4 MB flash, bez PSRAM; ESP-IDF 5.3.1, `-O2`; sygnał -77 dBm |
| KEM | PQClean `clean` rew. 2cc6471 (ta sama co w `pqcrypto 0.3.4`) na wszystkich platformach |
| X25519 | OpenSSL (laptop/Pi); na ESP32 mbedTLS (pierwsze pomiary) i Monocypher 4.0.2 (wersja końcowa) |

## 1. Koszt operacji KEM

| Algorytm | Laptop (Python) | Raspberry Pi 4B (Python) | ESP32 (C) |
|---|---|---|---|
| X25519 keygen / encaps / decaps | 0,07 / 0,10 / 0,05 ms | 0,12 / 0,37 / 0,26 ms | mbedTLS: 89 / 180 / 92 ms; **Monocypher: 15,8 / 31,8 / 15,9 ms** |
| ML-KEM-768 keygen / encaps / decaps | 0,13 / 0,13 / 0,16 ms | 0,17 / 0,19 / 0,22 ms | 9,2 / 10,4 / 11,8 ms |
| HQC-128 keygen / encaps / decaps | 2,8 / 5,8 / 8,8 ms | 6,6 / 13,3 / 20,1 ms | 321 / 650 / 1009 ms |

Rozmiary (B) klucz publiczny / prywatny / szyfrogram / sekret: X25519 32/32/32/32,
ML-KEM-768 1184/2400/1088/32, HQC-128 2249/2305/4433/64.

- Na ESP32 **ML-KEM-768 jest ok. 3x szybszy od X25519** nawet w szybkiej implementacji (Monocypher):
  32-bitowy rdzeń dobrze liczy 16-bitową arytmetykę ML-KEM, a 255-bitowe mnożenie krzywej jest drogie.
- HQC-128 jest ok. 60x wolniejszy od ML-KEM-768 na ESP32 i ok. 70x na Pi.
- Czasy HQC na ESP32 różnią się między powtórzeniami o kilka µs: implementacja działa w stałym czasie.
- Czasy z Pythona zawierają narzut CFFI, który dominuje przy operacjach rzędu ułamka ms.

## 2. Pamięć ESP32

PQClean nie alokuje pamięci dynamicznie: całe zużycie przypada na **stos**.

| Algorytm | Szczyt stosu keygen / encaps / decaps |
|---|---|
| X25519 (mbedTLS / Monocypher) | 1,1–1,2 KB |
| ML-KEM-768 | 10,8 / 14,0 / 15,0 KB |
| HQC-128 (PQClean bez zmian) | 34,0 / 51,8 / 56,2 KB |
| HQC-128 (bufor Karatsuby statycznie) | **12,2 / 30,0 / 34,5 KB** |

Największy pojedynczy blok to bufor roboczy mnożenia wielomianów Karatsuby w `vect_mul`
(22,2 KB). Opcja `HQC_STATIC_SCRATCH` przenosi go do pamięci statycznej (czyszczonej po każdym
użyciu): szczyt stosu spada o 22 KB, czas bez zmian, ale pamięć statyczna rośnie o tyle samo.
To przesunięcie, nie redukcja; zysk to mniejszy wymagany stos zadania i brak ryzyka przepełnienia.

Pełny klient (Wi-Fi + MQTT/TLS + protokół):

| | Wolna sterta po starcie | Po połączeniu | Minimum w trakcie | Stos zadania: przydział / szczyt |
|---|---|---|---|---|
| PQClean bez zmian | 216 KB | 57 KB | **36 KB** | 64 / 52,8 KB |
| HQC_STATIC_SCRATCH | 194 KB | 60 KB | **38 KB** | 40 / 31,0 KB |

ESP32 bez PSRAM mieści cały stos z HQC-128 w obu konfiguracjach z zapasem ok. 36–38 KB sterty.
Wariant statyczny zostawia 2,4 KB więcej wolnej pamięci i nie wymaga przydzielenia 64 KB
ciągłego stosu.

## 3. Serie końcowe end-to-end

Metodyka: ta sama brama i broker na laptopie; kolejność algorytmów rotowana co rundę (30 rund
handshake na algorytm), potem dla każdego rozmiaru paddingu (0, 1024, 4096 B) i algorytmu jedna
sesja z 40 odczytami co 200 ms. Pierwszy odczyt sesji pomijany w RTT.

### Handshake (mediana; p95 w nawiasie)

| | Raspberry Pi 4B | ESP32 | ESP32: obliczenia (encaps) | ESP32: sieć + brama | Offer / exchange |
|---|---|---|---|---|---|
| X25519 | 24,6 ms (97) | 80,9 ms | 34,0 ms | 46,8 ms | 364 / 289 B |
| ML-KEM-768 | 19,1 ms (53) | 68,8 ms (102) | 12,0 ms | 57,0 ms | 1905 / 1701 B |
| HQC-128 | 51,2 ms (85) | 741 ms | 652 ms | 88,5 ms | 3322 / 6158 B |

### RTT zaszyfrowanego odczytu (mediana)

| Padding | Rozmiar rekordu | Pi: X25519 / ML-KEM / HQC | ESP32: X25519 / ML-KEM / HQC |
|---|---|---|---|
| 0 B | ok. 295 B | 17,3 / 17,4 / 18,2 ms | 21,5 / 19,4 / 21,4 ms |
| 1024 B | ok. 1,66 KB | 17,2 / 17,3 / 18,0 ms | 25,5 / 25,4 / 25,3 ms |
| 4096 B | ok. 5,76 KB | 20,7 / 19,6 / 17,7 ms | 38,6 / 39,9 / 45,1 ms |

Skuteczność: Pi 360/360 odczytów i 90/90 handshake'ów; ESP32 359/360 odczytów i 90/90
handshake'ów w każdej konfiguracji (jeden odczyt bez ACK w ciągu 10 s).

### Wnioski

1. **Wybór KEM wpływa wyłącznie na handshake.** RTT odczytu nie zależy od algorytmu; zależy od
   urządzenia i rozmiaru danych (ESP32: ok. 20 ms -> 39 ms przy 4 KB; Pi: ok. 17 -> 20 ms).
2. **Na ESP32 HQC-128 kosztuje ok. 0,74 s na handshake, w 88% obliczenia na urządzeniu.**
   Przy odnawianiu sesji co 3 minuty to ok. 0,4% czasu pracy; dla czujnika nadającego co kilka
   sekund jest to akceptowalne, ale wyraźnie odczuwalne przy częstych ponownych połączeniach.
3. **ML-KEM-768 jest najlepszym wyborem dla ESP32**: najszybszy (także od X25519), 15 KB stosu,
   wiadomości ok. 1,7–1,9 KB. HQC-128 jest wykonalny jako alternatywa o innej podstawie
   matematycznej, kosztem ok. 60x dłuższych obliczeń, 3,6x większych wiadomości i 2–3x większego stosu.
4. **Sieć ESP32 jest wolniejsza od Pi** (część sieciowa handshake ok. 45–90 ms wobec ok. 19 ms
   całości na Pi); wyłączenie Nagle'a po stronie ESP32 nie zmieniło tego istotnie, więc przyczyną
   jest słaby sygnał i przetwarzanie TLS/Wi-Fi na mikrokontrolerze, nie TCP.
5. **Ogony rozkładu** (pojedyncze RTT/handshake rzędu 1–4 s) pojawiają się losowo w różnych
   algorytmach na obu urządzeniach: to zakłócenia hotspota Wi-Fi. Mediany są stabilne między seriami.

## 4. Optymalizacje i poprawki wprowadzone podczas testów

| Zmiana | Efekt |
|---|---|
| `TCP_NODELAY` w Mosquitto i `transport.py` (Nagle + opóźniony ACK) | Pi: RTT 54 -> 17 ms, handshake ML-KEM 65 -> 19 ms, X25519 161 -> 25 ms |
| X25519 na ESP32: Monocypher zamiast mbedTLS | encaps 180 -> 32 ms; handshake X25519 234 -> 81 ms |
| `HQC_STATIC_SCRATCH` (opcjonalnie) | stos HQC -22 KB, stos zadania 64 -> 40 KB, czas bez zmian |
| `TCP_NODELAY` po stronie ESP32 | brak istotnej zmiany (część sieciowa 48 -> 47 ms) |
| Brama: duplikat ostatniego rekordu (ponowienie MQTT QoS 1) dostaje ten sam ACK | ponowienia nie są liczone jako ataki (8 w serii ESP32); starsze rekordy nadal odrzucane |
| Certyfikaty z rozszerzeniami SKI/AKI (RFC 5280) + `--reissue-tls` | działanie z Pythonem 3.13 (ścisła weryfikacja) |
| `MQTT_BIND` w `.env` | broker dostępny dla urządzeń w sieci hotspota |
| ESP32: `CONFIG_LWIP_TCP_MSS=536` | przy słabym sygnale (-81…-85 dBm) ramki ~1400 B ginęły przez kilka minut (ping 1400 B: 0/40, 600 B: 39/40), co blokowało handshake; po zmianie 5/5 uruchomień bez nieudanego handshake (wcześniej ok. połowa) |
| Firmware klienta czeka na komendę startu z portu szeregowego | reset przy zamknięciu portu nie uruchamia drugiego eksperymentu równolegle (wcześniej zafałszowało to jedną serię Pi, powtórzoną) |

## 5. Wybór scenariusza

**Rekomendacja: scenariusz C (ESP32 jako pełny klient PQC) jako główny przedmiot badań,
scenariusz A (Raspberry Pi jako czujnik) jako punkt odniesienia dla urządzenia o większych zasobach.**

- Ryzyko z koncepcji (HQC nie zmieści się na ESP32) nie wystąpiło: HQC-128 działa natywnie razem
  z Wi-Fi i TLS przy tej samej, niezmienionej bramie. Wariant bramy zapasowej (B) nie jest
  konieczny; można go opisać jako rozwiązanie dla słabszych mikrokontrolerów (np. bez 40 KB stosu).
- Scenariusz C pokazuje pełny kompromis z koncepcji: czas obliczeń, pamięć (stos) i rozmiar
  wiadomości na prawdziwym urządzeniu IoT.

## Ograniczenia

- Jeden egzemplarz ESP32 i jedna sieć (hotspot laptopa, słaby sygnał -77 dBm).
- RNG ESP32 bez aktywnego radia nie jest pełnym źródłem entropii (dotyczy tylko benchmarku bez Wi-Fi).
- Brama w kontenerze na laptopie; czasy po stronie bramy nie są wynikami sprzętowymi.
- Brak pomiarów energii.

## Odtworzenie

```powershell
# Raspberry Pi jako czujnik (broker słucha na adresie hotspota: MQTT_BIND w .env;
# na Pi wpis "<adres laptopa> mosquitto" w /etc/hosts i tożsamość urządzenia z runtime/)
ssh <pi> 'cd pqc-iot-project && . .venv/bin/activate && scripts/pi_final_series.sh results/pi-final'

# ESP32: benchmark KEM (dwie konfiguracje)
cd firmware/esp32-kem-bench
pio run -e esp32dev -t upload --upload-port COM6; python ../read_results.py --output ../../results/esp32-kem-v2.csv
pio run -e esp32dev-hqc-static -t upload --upload-port COM6; python ../read_results.py --output ../../results/esp32-kem-hqc-static.csv

# ESP32: pełny klient (wifi.json na podstawie wifi.json.example)
cd firmware/esp32-pqc-client; python make_secrets.py
pio run -e esp32dev -t upload --upload-port COM6; python ../read_results.py --output ../../results/esp32-final.csv --timeout 900
```
