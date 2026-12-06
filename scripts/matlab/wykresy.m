% Wykresy wyników cząstkowych (prezentacja 7/8 grudnia) z surowych plików w results/.
% Uruchomienie z katalogu repozytorium:
%   matlab -batch "run('scripts/matlab/wykresy.m')"
% Wynik: docs/slides/matlab/W1..W4 (PNG 300 dpi). Słupek = mediana, wąsy = IQR (p25–p75).

clear; close all;
root = fileparts(fileparts(fileparts(mfilename('fullpath'))));
res = fullfile(root, 'results');
out = fullfile(root, 'docs', 'slides', 'matlab');
if ~exist(out, 'dir'), mkdir(out); end

algs  = {'x25519', 'ml-kem-768', 'hqc-128'};
names = {'X25519', 'ML-KEM-768', 'HQC-128'};
set(groot, 'defaultAxesFontSize', 13, 'defaultTextFontSize', 12, ...
    'defaultAxesFontName', 'Arial', 'defaultTextFontName', 'Arial', ...
    'defaultLegendFontSize', 12);

esp      = readcell(fullfile(res, 'esp32-kem-v2.csv'), 'Delimiter', ',');
espFinal = readcell(fullfile(res, 'esp32-final.csv'), 'Delimiter', ',');
espName  = containers.Map(algs, {'x25519-monocypher', 'ml-kem-768', 'hqc-128'});

%% W1. Enkapsulacja (operacja czujnika) na trzech platformach
pc = readtable(fullfile(res, 'crypto-pc.csv'));
pi = readtable(fullfile(res, 'crypto-pi.csv'));
E = zeros(3, 3);   % platforma x algorytm
for a = 1:3
    E(1, a) = median(pc.encaps_ms(strcmp(pc.algorithm, algs{a}) & pc.payload_bytes == 256));
    E(2, a) = median(pi.encaps_ms(strcmp(pi.algorithm, algs{a}) & pi.payload_bytes == 256));
    E(3, a) = espRow(esp, 'TIME', espName(algs{a}), 'encaps', 5) / 1000;
end
f = figure('Position', [100 100 1000 560]);
b = bar(E, 'grouped');
set(gca, 'YScale', 'log', 'XTickLabel', {'Laptop (Python)', 'Raspberry Pi 4B (Python)', 'ESP32 240 MHz (C)'});
ylim([0.05 3000]); grid on; box on;
ylabel('czas enkapsulacji [ms] (skala log.)');
title('Enkapsulacja KEM na trzech platformach (mediana)');
legend(names, 'Location', 'northwest');
labelBars(b, '%.3g', E');
exportgraphics(f, fullfile(out, 'W1_enkapsulacja_platformy.png'), 'Resolution', 300);

%% W2. Zasoby na ESP32: szczyt stosu operacji i rozmiar danych KEM
ops = {'keygen', 'encaps', 'decaps'};
S = zeros(3, 3);   % operacja x algorytm
for a = 1:3
    for o = 1:3
        S(o, a) = espRow(esp, 'STACK', espName(algs{a}), ops{o}, 4) / 1024;
    end
end
Z = zeros(2, 3);   % [klucz publiczny; szyfrogram] x algorytm
for a = 1:3
    r = esp(strcmp(esp(:, 1), 'SIZE') & strcmp(esp(:, 2), espName(algs{a})), :);
    Z(:, a) = [r{3}; r{5}];
end
f = figure('Position', [100 100 1150 520]);
tiledlayout(1, 2, 'TileSpacing', 'compact', 'Padding', 'compact');
nexttile;
b = bar(S, 'grouped'); grid on; box on;
set(gca, 'XTickLabel', {'generacja kluczy', 'enkapsulacja', 'dekapsulacja'});
ylabel('szczyt stosu [KB]'); ylim([0 70]);
title('a) Pamięć operacji KEM na ESP32');
legend(names, 'Location', 'northwest'); labelBars(b, '%.1f', S');
nexttile;
b = bar(Z, 'grouped'); grid on; box on;
set(gca, 'XTickLabel', {'klucz publiczny', 'szyfrogram KEM'});
ylabel('rozmiar [B]'); ylim([0 5200]);
title('b) Rozmiar danych KEM przesyłanych w sieci');
legend(names, 'Location', 'northwest'); labelBars(b, '%d', Z');
exportgraphics(f, fullfile(out, 'W2_esp32_pamiec_rozmiary.png'), 'Resolution', 300);

%% W3. Czas pełnego handshake'u: Raspberry Pi vs ESP32
piHs = readDevice(fullfile(res, 'pi-final', 'hs'));
H = zeros(2, 3); Lo = H; Hi = H; C = zeros(1, 3);
for a = 1:3
    v = piHs.handshake_ms(strcmp(piHs.algorithm, algs{a}) & strcmp(piHs.status, 'ok'));
    v = v(~isnan(v));
    [H(1, a), Lo(1, a), Hi(1, a)] = stats(v);
    r = espFinal(strcmp(espFinal(:, 1), 'HS') & strcmp(espFinal(:, 2), algs{a}) ...
                 & cellfun(@(x) isnumeric(x) && x ~= 0, espFinal(:, 3)), :);
    [H(2, a), Lo(2, a), Hi(2, a)] = stats(cell2mat(r(:, 4)));
    C(a) = median(cell2mat(r(:, 5)));
end
f = figure('Position', [100 100 1150 520]);
tiledlayout(1, 2, 'TileSpacing', 'compact', 'Padding', 'compact');
nexttile;
b = bar(H, 'grouped'); hold on; grid on; box on;
for a = 1:3
    errorbar(b(a).XEndPoints, H(:, a)', H(:, a)' - Lo(:, a)', Hi(:, a)' - H(:, a)', ...
             'k', 'LineStyle', 'none', 'CapSize', 6);
end
set(gca, 'YScale', 'log', 'XTickLabel', {'Raspberry Pi 4B', 'ESP32'});
ylim([5 2000]); ylabel('czas handshake [ms] (skala log.)');
title('a) Handshake end-to-end (mediana, IQR)');
legend(names, 'Location', 'northwest'); labelBars(b, '%.0f', Hi');
nexttile;
b = barh([C; H(2, :) - C]', 'stacked'); grid on; box on;
b(1).FaceColor = [0 0.4470 0.7410]; b(2).FaceColor = [0.75 0.75 0.75];
set(gca, 'YTickLabel', names, 'YDir', 'reverse'); xlim([0 900]);
xlabel('czas [ms]'); title('b) ESP32: obliczenia vs sieć i brama');
legend({'obliczenia na ESP32', 'sieć + brama'}, 'Location', 'southeast');
for a = 1:3
    text(H(2, a) + 10, a, sprintf('%.0f ms', H(2, a)), 'VerticalAlignment', 'middle');
end
exportgraphics(f, fullfile(out, 'W3_handshake.png'), 'Resolution', 300);

%% W4. Opóźnienie odczytu a rozmiar danych (po zestawieniu sesji)
piRtt = readDevice(fullfile(res, 'pi-final', 'rtt'));
pads = [0 1024 4096];
f = figure('Position', [100 100 1150 520]);
tl = tiledlayout(1, 2, 'TileSpacing', 'compact', 'Padding', 'compact');
for d = 1:2
    M = zeros(3, 3); Lo = M; Hi = M;
    for p = 1:3
        for a = 1:3
            if d == 1
                k = strcmp(espFinal(:, 1), 'RTT') & strcmp(espFinal(:, 2), algs{a}) ...
                    & cellfun(@(x) isequal(x, pads(p)), espFinal(:, 3)) ...
                    & ~cellfun(@(x) isequal(x, 1), espFinal(:, 4));
                v = cell2mat(espFinal(k, 5));
            else
                k = strcmp(piRtt.algorithm, algs{a}) & piRtt.padding_bytes == pads(p) ...
                    & strcmp(piRtt.status, 'ok') & piRtt.sequence ~= 1;
                v = piRtt.rtt_ms(k);
            end
            [M(p, a), Lo(p, a), Hi(p, a)] = stats(v);
        end
    end
    nexttile;
    b = bar(M, 'grouped'); hold on; grid on; box on;
    for a = 1:3
        errorbar(b(a).XEndPoints, M(:, a)', M(:, a)' - Lo(:, a)', Hi(:, a)' - M(:, a)', ...
                 'k', 'LineStyle', 'none', 'CapSize', 6);
    end
    set(gca, 'XTickLabel', {'0 B', '1 KB', '4 KB'}); ylim([0 75]);
    xlabel('dodatkowe dane w odczycie'); ylabel('RTT odczytu [ms]');
    if d == 1, title('a) ESP32'); else, title('b) Raspberry Pi 4B'); end
    legend(names, 'Location', 'north', 'Orientation', 'horizontal'); labelBars(b, '%.0f', Hi');
end
title(tl, 'Opóźnienie odczytu po zestawieniu sesji (mediana, IQR)', 'FontSize', 14, 'FontWeight', 'bold');
exportgraphics(f, fullfile(out, 'W4_rtt_payload.png'), 'Resolution', 300);

disp(['Zapisano wykresy w ' out]);

%% --- funkcje pomocnicze ------------------------------------------------------
function v = espRow(c, kind, alg, op, col)
    r = c(strcmp(c(:, 1), kind) & strcmp(c(:, 2), alg) & strcmp(c(:, 3), op), :);
    v = r{1, col};
end

function T = readDevice(folder)
    files = dir(fullfile(folder, 'device-*.csv'));
    parts = cell(numel(files), 1);
    for i = 1:numel(files)
        opts = detectImportOptions(fullfile(folder, files(i).name));
        opts = setvartype(opts, {'algorithm', 'status', 'sid'}, 'char');
        parts{i} = readtable(fullfile(folder, files(i).name), opts);
    end
    T = vertcat(parts{:});
end

function [m, lo, hi] = stats(v)
    v = v(:);
    m = median(v); lo = prctile(v, 25); hi = prctile(v, 75);
end

function labelBars(b, fmt, top)
    % Value of each bar, written just above its whisker (top) so the two never overlap.
    for k = 1:numel(b)
        y = b(k).YEndPoints;
        if strcmp(get(b(k).Parent, 'YScale'), 'log'), pos = top(k, :) * 1.08;
        else, pos = top(k, :) + 0.012 * diff(ylim(b(k).Parent)); end
        text(b(k).XEndPoints, pos, compose(fmt, y), 'HorizontalAlignment', 'center', ...
             'VerticalAlignment', 'bottom', 'FontSize', 10);
    end
end

function note(f, s)
    annotation(f, 'textbox', [0 0 1 0.04], 'String', s, 'EdgeColor', 'none', ...
               'FontSize', 9, 'Color', [0.3 0.3 0.3], 'HorizontalAlignment', 'left');
end
