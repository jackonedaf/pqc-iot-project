# Metodyka i szablon raportu

PDF przewiduje pomiary fizyczne. Repozytorium dostarcza oprogramowanie pomiarowe; nie zawiera
zmyślonych wyników sprzętowych ani deklaracji, że HQC mieści się w RAM ESP32.

## Plan badań

1. Zapisz model urządzenia, CPU/taktowanie, RAM, system, architekturę, wersje bibliotek, commit,
   ograniczenia kontenera, temperaturę/tryb zasilania i sposób połączenia sieciowego.
2. Na jednym hoście wykonaj rozgrzewkę (oddzielny, odłożony plik), a następnie co najmniej 100–1000
   iteracji każdego algorytmu dla tych samych rozmiarów danych. Powtórz serię kilka razy.
3. Porównaj generację, enkapsulację, dekapsulację, HKDF, AES-GCM, czas CPU i rozmiary kluczy/szyfrogramów.
   RSS w CSV jest pomiarem procesu przed/po. Szczyt zmierz osobnym profilerem natywnym lub
   `/usr/bin/time -v` na osobnych procesach dla algorytmu; nie używaj wyłącznie tracemalloc dla kodu C.
4. Dla sieci utrzymuj stałe QoS 1, TLS, lokalizację brokera, interwał i konfigurację. Mierz różne
   rozmiary dopełnienia, algorytmy i warianty Ethernet/Wi-Fi. Dłuższe eksperymenty archiwizuj oddzielnie.
5. Raportuj liczbę prób, medianę, średnią, p95 RTT, rozkład i udział braku ACK; odróżnij timeout aplikacji
   od utraty ramek/pakietów. Rozróżnij czas handshake od czasu telemetrii już po ustanowieniu sesji.
6. Uruchom scenariusze MITM/replay i zachowaj logi bramy oraz kontrolne poprawne odczyty po ataku.
7. Uruchom oprogramowanie na fizycznym Raspberry Pi. Dla ESP32 przygotuj firmware i zmierz wolny/minimalny
   heap oraz stack high-water mark; przy braku zasobów udokumentuj błąd/OOM i wariant bramy Pi.

## Seria porównawcza ESP32: ML-KEM i HQC

Benchmark `firmware/esp32-kem-bench` mierzy wszystkie poziomy parametrów ML-KEM-512/768/1024
i HQC-128. Wariant stosowy zbiera po 100 próbek keygen/encaps/decaps dla każdego ML-KEM oraz
HQC-128, ale jawnie pomija HQC-192 i HQC-256: na ESP32-A HQC-192 przekroczył dostępny stos podczas
sondowania encaps. Wariant `esp32dev-hqc-static` zbiera 100/100/100/100/60/20 próbek odpowiednio
dla ML-KEM-512/768/1024 i HQC-128/192/256, o ile dostępny stos spełnia próg bezpieczeństwa;
w przeciwnym razie firmware zapisuje jawny rekord `SKIP`. X25519 mbedTLS i Monocypher są kontrolami
(po 20 próbek).
Wariant statyczny wymaga co najmniej 96 KiB stosu dla HQC-192 i 112 KiB dla HQC-256. HQC-256
przekroczył stos ESP32-A również przy 100 KiB podczas `encaps`; bieżący pomiar tej płytki ma
102 400 B dostępnego stosu, więc HQC-256 jest bezpiecznie pomijany zamiast powodować restart.
Pełna seria daje 400 cykli PQC / 1200 próbek operacji w wariancie stosowym i maksymalnie
480 cykli / 1440 próbek operacji w wariancie statycznym. Dwie płytki w obu wariantach dają
maksymalnie 5280 próbek operacji PQC; każdy `SKIP` HQC-256 zmniejsza wynik o 60 próbek.
Liczby prób HQC maleją dla większych parametrów, by utrzymać serię w docelowym budżecie około
30–60 minut. Rzeczywisty czas należy zmierzyć; jeśli seria przekracza godzinę, zatrzymaj ją po
zapisaniu częściowego CSV i zmniejsz liczbę iteracji dla następnego przebiegu.

Warianty `esp32dev` (scratch HQC na stosie) i `esp32dev-hqc-static` (scratch Karatsuby HQC
w jednym buforze statycznym 72 080 B) porównują wykorzystanie stosu z pamięcią statyczną. Bufor
jest współdzielony sekwencyjnie przez wszystkie poziomy HQC i czyszczony po mnożeniu; wariant
statyczny nie jest reentrant. Zmiana dotyczy HQC; ML-KEM działa identycznym kodem w obu firmware
i stanowi powtórzony pomiar kontrolny. Analizuj high-water mark stosu razem z wolną stertą i
rozmiarem sekcji DRAM, bo scratch przenosi pamięć ze stosu do BSS, a nie eliminuje jej. Algorytmy
uruchamiane są sekwencyjnie.
Każda próbka zawiera czas w mikrosekundach, kod powodzenia operacji i wynik porównania sekretu.
Osobne rekordy zawierają high-water mark stosu, minimalną wolną stertę oraz rozmiary artefaktów.

Uruchom obie konfiguracje na obu płytkach. Dla ML-KEM i HQC-128 to crossover, który ogranicza
pomylenie efektu wariantu z różnicami między egzemplarzami; HQC-192/256 są mierzone tylko w buildzie
statycznym z powodu ograniczeń stosu wariantu standardowego. Firmware emituje próbki operacji przed
sondowaniem stosu, by ewentualny panic podczas sondowania nie utracił już zebranych czasów.
Wgrywanie firmware nadpisuje aplikację;
nie trzeba kasować całej pamięci flash. Zbuduj każdy wariant przed rozpoczęciem serii i nie uznawaj
wyników za poprawne, jeśli kompilacja lub flashowanie zgłosiły błąd.

Przykładowa kolejność dla portów `/dev/ttyUSB0` i `/dev/ttyUSB1` (przed każdą komendą sprawdź porty;
numery mogą się zmienić po odłączeniu USB):

```sh
cd firmware/esp32-kem-bench
~/.platformio/penv/bin/pio run -e esp32dev -t upload --upload-port /dev/ttyUSB0
~/.platformio/penv/bin/pio run -e esp32dev -t upload --upload-port /dev/ttyUSB1
python ../read_results.py --port /dev/ttyUSB0 --board esp32-a --variant pqclean \
  --output ../../results/esp32-a-pqclean.csv
python ../read_results.py --port /dev/ttyUSB1 --board esp32-b --variant pqclean \
  --output ../../results/esp32-b-pqclean.csv

~/.platformio/penv/bin/pio run -e esp32dev-hqc-static -t upload --upload-port /dev/ttyUSB0
~/.platformio/penv/bin/pio run -e esp32dev-hqc-static -t upload --upload-port /dev/ttyUSB1
python ../read_results.py --port /dev/ttyUSB0 --board esp32-a --variant hqc-static \
  --output ../../results/esp32-a-hqc-static.csv
python ../read_results.py --port /dev/ttyUSB1 --board esp32-b --variant hqc-static \
  --output ../../results/esp32-b-hqc-static.csv
```

Logger resetuje urządzenie, czeka na `BEGIN`/`DONE` i zapisuje osobny CSV (ścieżka wyjściowa jest
jawna). Nie nadpisuje istniejącego pliku bez opcji `--overwrite`; preferuj nową nazwę dla kolejnych
prób. Domyślny limit odbioru to 60 minut. Firmware emituje próbki od razu po każdym cyklu KEM;
po timeout/resecie/panice logger zachowuje dotąd zebrane wiersze wraz ze statusem `completion`,
a następnie zgłasza błąd — częściowych danych nie traktuj jako pełnej serii. `SKIP` oznacza
parametr celowo pominięty z ograniczeń pamięci. Nie wysyła automatycznie komendy startowej do
firmware klienta. CSV zawiera wiersze `sample`, `stack`, `size`, `info`, `skip` i status uruchomienia.
Jeżeli płytki mają inne porty, podaj aktualne ścieżki; CP2102 obu egzemplarzy mogą zgłaszać taki sam
numer seryjny.

Po zebraniu serii połącz ją w jeden plik, zachowując nagłówek tylko raz, lub przekaż pliki osobno do
skryptu:

```sh
python scripts/plot_esp32_kem.py \
  --input results/esp32-a-pqclean.csv results/esp32-b-pqclean.csv \
          results/esp32-a-hqc-static.csv results/esp32-b-hqc-static.csv \
  --out results/esp32-figures
```

Wykres pudełkowy pokazuje medianę, kwartyle, wąsy do 1.5 IQR i odstające punkty dla surowych
próbek; kropki to indywidualne obserwacje. `esp32-kem-summary.csv` zawiera dodatkowo średnią,
odchylenie standardowe, p95, min/max, liczbę sukcesów i błędów, szczyt stosu, minimalną stertę.
Wykres `esp32-kem-total-time.png` pokazuje sumę median keygen/encaps/decaps (nie czas handshake'u),
a `esp32-kem-static-impact-<board>.png` opisowo porównuje mediany wariantu statycznego i stosowego
dla wspólnych algorytmów. Wykresy rozmiarów pokazują rozmiary artefaktów dla zestawów parametrów.
Dla porównania wariantów podaj CSV z obu przebiegów jako argumenty `--input`.

Do wniosków używaj tylko próbek z `rc=0` i `shared_secret_match=1`; błędy są raportowane osobno.
Porównuj mediany i rozkłady między wariantami na tej samej płytce oraz między płytkami dla tego
samego wariantu. Seria kompletna ma podane wyżej liczby próbek dla każdego zestawu i operacji,
`completion=done`, zero błędów i zgodne sekrety; zapisz też wersję ESP-IDF z wierszy `info`.
Przy małej liczbie próbek HQC-256 pokazuj każdy punkt i nie wyciągaj wniosków z samego kształtu
boxplota; raportuj też liczbę obserwacji.

## Co wymaga dalszej pracy sprzętowej

- Sterownik prawdziwego czujnika i firmware ESP32.
- Osobno zabezpieczony kanał ESP32 → Pi przy wariancie bramy.
- Zmierzona, a nie szacowana zgodność HQC/ML-KEM z dostępnym RAM i czasem obliczeń ESP32.
- Fizyczne pomiary energii, szczytu RAM oraz utraty pakietów, jeśli są częścią końcowych badań.

## Układ raportu końcowego

1. Cel i hipotezy (kompromis ML-KEM/HQC względem X25519).
2. Architektura i granice zaufania.
3. Protokół, tożsamości, zarządzanie kluczami i model zagrożeń.
4. Stanowisko, metodologia i wersje.
5. Surowe CSV, statystyki, wykresy czasu/rozmiarów/pamięci.
6. Scenariusze ataków: wejście, oczekiwanie, obserwacja, log i ograniczenia dowodu.
7. Wyniki na urządzeniach, ewentualny brak RAM HQC i uzasadnienie bramy.
8. Ograniczenia, wnioski i dalsze prace.

Przy publikacji usuń sekrety i identyfikatory środowiska. W wynikach podaj, czy były uzyskane
w kontenerze na komputerze, bezpośrednio na Raspberry Pi czy na mikrokontrolerze.
