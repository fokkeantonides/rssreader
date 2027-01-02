<?php
// --- CONFIGURATIE ---
$defaultMaxItemsPerFeed = 0;    // 0 = geen limiet (hele feed inlezen)
$maxArchiveItems        = 1000; // max aantal artikelen in historie (rss_cache.json)
$maxReadIds             = 5000; // max aantal bewaarde gelezen-statussen
$cacheMinutes           = 30;

$feedsFile     = __DIR__ . '/rss_feeds.json';
$stateFile     = __DIR__ . '/rss_state.json';
$favoritesFile = __DIR__ . '/rss_favorites.json';
$settingsFile  = __DIR__ . '/rss_settings.json';
$cacheFile     = __DIR__ . '/rss_cache.json';

// --- LOGIN CONFIGURATIE ---
$authUser         = 'fokke';
$authPassSalt     = 'b2988fe987e8e87e1bf2ea8d76ab7a4c';
$authPassHash     = '53ba258a7af564edaf756ecdbaab15a0a8789e115920b346a526bb62a20c82ac';
// Tip: om wachtwoord te wijzigen kun je $authPassHash ook vervangen door output van password_hash('nieuw', PASSWORD_DEFAULT)
$authCookieName   = 'rss_auth';
$authCookieSecret = 'b3f467f0f80a5a32a72782ae4e749277874e3a4ea00b4e4f5d5be9d71e0b841b';
$authLifetimeDays = 30;

$debug      = isset($_GET['debug']);
$isEmbed    = isset($_GET['embed']);
$embedLimit = isset($_GET['limit']) ? max(1, (int)$_GET['limit']) : null;

$authIsHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
$authBasePath = parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH) ?: 'rss.php';

$authVerifyCookie = function () use ($authCookieName, $authUser, $authCookieSecret): bool {
    $raw = (string)($_COOKIE[$authCookieName] ?? '');
    if ($raw === '') return false;
    $parts = explode('|', $raw, 3);
    if (count($parts) !== 3) return false;
    [$user, $exp, $sig] = $parts;
    if (!ctype_digit($exp) || (int)$exp <= time()) return false;
    if (!hash_equals($authUser, $user)) return false;
    $expected = hash_hmac('sha256', $user . '|' . $exp, $authCookieSecret);
    return hash_equals($expected, $sig);
};

$authSetCookie = function (int $expires) use ($authCookieName, $authUser, $authCookieSecret, $authIsHttps): void {
    $value = $expires > time()
        ? $authUser . '|' . $expires . '|' . hash_hmac('sha256', $authUser . '|' . $expires, $authCookieSecret)
        : '';
    setcookie($authCookieName, $value, [
        'expires'  => $expires,
        'path'     => '/',
        'secure'   => $authIsHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
};

$authVerifyPassword = function (string $password) use ($authPassSalt, $authPassHash): bool {
    if (strpos($authPassHash, '$') === 0) {
        return password_verify($password, $authPassHash);
    }
    return hash_equals($authPassHash, hash('sha256', $authPassSalt . $password));
};

if (isset($_GET['logout'])) {
    $authSetCookie(time() - 3600);
    $logoutQuery = [];
    if ($isEmbed) $logoutQuery['embed'] = '1';
    if ($embedLimit !== null) $logoutQuery['limit'] = (string)$embedLimit;
    $target = $authBasePath . (!empty($logoutQuery) ? '?' . http_build_query($logoutQuery) : '');
    header('Location: ' . $target);
    exit;
}

if (!$authVerifyCookie()) {
    $loginError = '';
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'login') {
        $inputUser = trim((string)($_POST['username'] ?? ''));
        $inputPass = (string)($_POST['password'] ?? '');
        if (hash_equals($authUser, $inputUser) && $authVerifyPassword($inputPass)) {
            $authSetCookie(time() + ($authLifetimeDays * 86400));
            $redirectQuery = [];
            foreach (['embed', 'limit', 'manage', 'favorites', 'category', 'feed'] as $k) {
                if (isset($_GET[$k]) && $_GET[$k] !== '') {
                    $redirectQuery[$k] = (string)$_GET[$k];
                }
            }
            $target = $authBasePath . (!empty($redirectQuery) ? '?' . http_build_query($redirectQuery) : '');
            header('Location: ' . $target);
            exit;
        }
        usleep(300000);
        $loginError = 'Onjuiste gebruikersnaam of wachtwoord.';
    }

    $cssFile = __DIR__ . '/rss.css';
    $cssVer  = file_exists($cssFile) ? (string)filemtime($cssFile) : '1';
    ?>
<!DOCTYPE html>
<html lang="nl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Inloggen – RSS Reader</title>
    <link rel="stylesheet" href="rss.css?v=<?= htmlspecialchars($cssVer, ENT_QUOTES, 'UTF-8') ?>">
</head>
<body<?= $isEmbed ? ' class="embed"' : '' ?>>
<div class="login-wrap">
    <form method="POST" class="login-card" autocomplete="on">
        <input type="hidden" name="action" value="login">
        <h1>RSS Reader</h1>
        <?php if ($loginError !== ''): ?>
            <div class="login-error"><?= htmlspecialchars($loginError, ENT_QUOTES, 'UTF-8') ?></div>
        <?php endif; ?>
        <div class="login-field">
            <label for="login-user">Gebruikersnaam</label>
            <input id="login-user" type="text" name="username" autocomplete="username" required autofocus>
        </div>
        <div class="login-field">
            <label for="login-pass">Wachtwoord</label>
            <input id="login-pass" type="password" name="password" autocomplete="current-password" required>
        </div>
        <button type="submit" class="btn">Inloggen</button>
    </form>
</div>
</body>
</html>
    <?php
    exit;
}

if ($debug) {
    ini_set('display_errors', '1');
    error_reporting(E_ALL);
}

// --- HULPFUNCTIES ---  
function loadJsonArray(string $file): array {
    if (!file_exists($file)) return [];
    $data = json_decode((string)file_get_contents($file), true);
    return is_array($data) ? $data : [];
}

function saveJson(string $file, array $data): void {
    $json = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if ($json === false) return;

    $tmp = $file . '.tmp.' . getmypid();
    if (@file_put_contents($tmp, $json, LOCK_EX) !== false) {
        if (@rename($tmp, $file)) {
            return;
        }
        @unlink($tmp);
    }
    @file_put_contents($file, $json, LOCK_EX);
}

function loadSettings(string $settingsFile, int $defaultMaxItemsPerFeed): array {
    $settings = loadJsonArray($settingsFile);
    return [
        'max_items_per_feed' => max(0, (int)($settings['max_items_per_feed'] ?? $defaultMaxItemsPerFeed)),
        'only_unread'        => (bool)($settings['only_unread'] ?? false),
    ];
}

function normalizeCategory(string $category): string {
    $clean = trim((string)preg_replace('/\s+/', ' ', $category));
    return mb_substr($clean, 0, 60);
}

function collectOpmlFeeds(SimpleXMLElement $node, string $currentCategory, array &$results): void {
    foreach ($node->outline as $outline) {
        $url = trim((string)($outline['xmlUrl'] ?? ''));
        if ($url !== '') {
            $name = trim((string)($outline['title'] ?: $outline['text'] ?: $url));
            $results[] = [
                'name'     => $name,
                'url'      => $url,
                'category' => $currentCategory,
            ];
        } else {
            $folder = trim((string)($outline['title'] ?: $outline['text'] ?: ''));
            $nextCategory = $folder !== '' ? normalizeCategory($folder) : $currentCategory;
            collectOpmlFeeds($outline, $nextCategory, $results);
        }
    }
}

function loadFeeds(string $feedsFile): array {
    if (!file_exists($feedsFile)) {
        saveJson($feedsFile, []);
        return [];
    }
    $data = loadJsonArray($feedsFile);
    $normalized = [];
    foreach ($data as $row) {
        if (!empty($row['url'])) {
            $normalized[] = [
                'name'     => trim((string)($row['name'] ?? $row['url'])),
                'url'      => trim((string)$row['url']),
                'enabled'  => (bool)($row['enabled'] ?? true),
                'category' => normalizeCategory((string)($row['category'] ?? '')),
            ];
        }
    }
    return $normalized;
}

function fetchFeed(string $url, array &$errors): ?string {
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS      => 5,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT        => 10,
            CURLOPT_ENCODING       => '',
            CURLOPT_USERAGENT      => 'Mozilla/5.0 (compatible; DokuWikiRSSReader/2.1)',
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $body = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err  = curl_error($ch);
        curl_close($ch);

        if ($body === false || $code >= 400) {
            $errors[] = "cURL fout voor {$url}: HTTP {$code} {$err}";
            return null;
        }
        return $body;
    }

    if (!ini_get('allow_url_fopen')) {
        $errors[] = 'Geen cURL beschikbaar en allow_url_fopen staat uit.';
        return null;
    }

    $context = stream_context_create([
        'http' => [
            'timeout'         => 10,
            'follow_location' => 1,
            'user_agent'      => 'Mozilla/5.0 (compatible; DokuWikiRSSReader/2.1)',
        ],
    ]);
    $body = @file_get_contents($url, false, $context);
    if ($body === false) {
        $errors[] = "file_get_contents mislukt voor {$url}";
        return null;
    }
    return $body;
}

function fetchFeedsParallel(array $feeds, array &$errors, int $batchSize = 8): array {
    $results = [];
    if (empty($feeds)) return $results;

    if (!function_exists('curl_multi_init')) {
        foreach ($feeds as $i => $feed) {
            $results[$i] = fetchFeed($feed['url'], $errors);
        }
        return $results;
    }

    foreach (array_chunk($feeds, $batchSize, true) as $chunk) {
        $mh      = curl_multi_init();
        $handles = [];
        foreach ($chunk as $i => $feed) {
            $ch = curl_init($feed['url']);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => true,
                CURLOPT_MAXREDIRS      => 5,
                CURLOPT_CONNECTTIMEOUT => 5,
                CURLOPT_TIMEOUT        => 10,
                CURLOPT_ENCODING       => '',
                CURLOPT_USERAGENT      => 'Mozilla/5.0 (compatible; DokuWikiRSSReader/2.1)',
                CURLOPT_SSL_VERIFYPEER => true,
            ]);
            curl_multi_add_handle($mh, $ch);
            $handles[$i] = $ch;
        }

        $running = 0;
        do {
            $status = curl_multi_exec($mh, $running);
            if ($running > 0) {
                $selected = curl_multi_select($mh, 1.0);
                if ($selected === -1) {
                    usleep(10000);
                }
            }
        } while ($running > 0 && $status === CURLM_OK);

        foreach ($handles as $i => $ch) {
            $body = curl_multi_getcontent($ch);
            $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $err  = curl_error($ch);
            if ($body === false || $body === '' || $code >= 400) {
                $errors[]    = "cURL fout voor {$chunk[$i]['url']}: HTTP {$code} {$err}";
                $results[$i] = null;
            } else {
                $results[$i] = $body;
            }
            curl_multi_remove_handle($mh, $ch);
            curl_close($ch);
        }
        curl_multi_close($mh);
    }

    return $results;
}

function forceRefreshNextLoad(string $cacheFile): void {
    // Zet de bestandstijd terug in het verleden zodat de historie behouden blijft,
    // maar de feeds direct opnieuw worden opgehaald en samengevoegd.
    if (file_exists($cacheFile)) {
        @touch($cacheFile, 1);
    }
}

function groupItemsByWeek(array $items): array {
    $tz             = new DateTimeZone(date_default_timezone_get());
    $now            = new DateTimeImmutable('now', $tz);
    $currentWeekKey = $now->format('o-\WW');
    $prevWeekKey    = $now->modify('-7 days')->format('o-\WW');
    $currentIsoYear = (int)$now->format('o');
    $months         = [
        1 => 'jan', 2 => 'feb', 3 => 'mrt', 4 => 'apr',
        5 => 'mei', 6 => 'jun', 7 => 'jul', 8 => 'aug',
        9 => 'sep', 10 => 'okt', 11 => 'nov', 12 => 'dec',
    ];

    $groups = [];
    foreach ($items as $item) {
        $dt      = (new DateTimeImmutable('@' . (int)($item['time'] ?? 0)))->setTimezone($tz);
        $isoYear = (int)$dt->format('o');
        $isoWeek = (int)$dt->format('W');
        $weekKey = sprintf('%04d-W%02d', $isoYear, $isoWeek);

        if (!isset($groups[$weekKey])) {
            $monday     = $dt->setISODate($isoYear, $isoWeek, 1);
            $sunday     = $monday->modify('+6 days');
            $rangeLabel = (int)$monday->format('j') . ' ' . $months[(int)$monday->format('n')]
                        . ' – '
                        . (int)$sunday->format('j') . ' ' . $months[(int)$sunday->format('n')];

            if ($weekKey === $currentWeekKey) {
                $label = "Deze week · Week {$isoWeek} ({$rangeLabel})";
            } elseif ($weekKey === $prevWeekKey) {
                $label = "Vorige week · Week {$isoWeek} ({$rangeLabel})";
            } elseif ($isoYear !== $currentIsoYear) {
                $label = "Week {$isoWeek}, {$isoYear} ({$rangeLabel})";
            } else {
                $label = "Week {$isoWeek} ({$rangeLabel})";
            }

            $groups[$weekKey] = [
                'label' => $label,
                'items' => [],
            ];
        }

        $groups[$weekKey]['items'][] = $item;
    }

    return $groups;
}

$manageMode      = isset($_GET['manage']);
$settings        = loadSettings($settingsFile, $defaultMaxItemsPerFeed);
$maxItemsPerFeed = $settings['max_items_per_feed'];
$feeds           = loadFeeds($feedsFile);

// --- ACTIES: FEEDBEHEER & INSTELLINGEN ---
$notice = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
    $action = $_POST['action'];

    if ($action === 'save_settings') {
        $newMaxFeed = max(0, (int)($_POST['max_items_per_feed'] ?? $defaultMaxItemsPerFeed));
        $maxChanged = ($newMaxFeed !== $maxItemsPerFeed);

        $settings['max_items_per_feed'] = $newMaxFeed;
        $maxItemsPerFeed                = $newMaxFeed;

        saveJson($settingsFile, $settings);
        $maxLabel = $maxItemsPerFeed === 0 ? 'onbeperkt' : "max {$maxItemsPerFeed}/feed";
        if ($maxChanged) {
            forceRefreshNextLoad($cacheFile);
            $notice = "Instellingen opgeslagen ({$maxLabel}). Feeds worden bijgewerkt met behoud van historie.";
        } else {
            $notice = "Instellingen opgeslagen ({$maxLabel}).";
        }
    } elseif ($action === 'add_feed') {
        $name     = trim((string)($_POST['name'] ?? ''));
        $url      = trim((string)($_POST['url'] ?? ''));
        $category = normalizeCategory((string)($_POST['category'] ?? ''));
        if (filter_var($url, FILTER_VALIDATE_URL) && preg_match('#^https?://#i', $url)) {
            $feeds[] = [
                'name'     => $name !== '' ? $name : (string)parse_url($url, PHP_URL_HOST),
                'url'      => $url,
                'enabled'  => true,
                'category' => $category,
            ];
            saveJson($feedsFile, array_values($feeds));
            forceRefreshNextLoad($cacheFile);
            $notice = 'Feed toegevoegd. Nieuwe items worden direct opgehaald.';
        } else {
            $notice = 'Ongeldige URL (gebruik http:// of https://).';
        }
    } elseif ($action === 'update_feed_category') {
        $idx      = (int)($_POST['index'] ?? -1);
        $category = normalizeCategory((string)($_POST['category'] ?? ''));
        if (isset($feeds[$idx])) {
            $feeds[$idx]['category'] = $category;
            saveJson($feedsFile, array_values($feeds));
            $notice = $category !== ''
                ? "Categorie voor \"{$feeds[$idx]['name']}\" bijgewerkt naar \"{$category}\"."
                : "Categorie voor \"{$feeds[$idx]['name']}\" verwijderd.";
        }
    } elseif ($action === 'rename_category') {
        $oldCategory = normalizeCategory((string)($_POST['old_category'] ?? ''));
        $newCategory = normalizeCategory((string)($_POST['new_category'] ?? ''));
        if ($oldCategory !== '' && $oldCategory !== $newCategory) {
            $updated = 0;
            foreach ($feeds as &$feedRow) {
                if ($feedRow['category'] === $oldCategory) {
                    $feedRow['category'] = $newCategory;
                    $updated++;
                }
            }
            unset($feedRow);
            if ($updated > 0) {
                saveJson($feedsFile, array_values($feeds));
                $notice = $newCategory !== ''
                    ? "Categorie \"{$oldCategory}\" hernoemd naar \"{$newCategory}\" ({$updated} feed(s))."
                    : "Categorie \"{$oldCategory}\" losgekoppeld van {$updated} feed(s).";
            }
        }
    } elseif ($action === 'toggle_feed') {
        $idx = (int)($_POST['index'] ?? -1);
        if (isset($feeds[$idx])) {
            $feeds[$idx]['enabled'] = !$feeds[$idx]['enabled'];
            saveJson($feedsFile, array_values($feeds));
            if ($feeds[$idx]['enabled']) {
                forceRefreshNextLoad($cacheFile);
            }
            $notice = 'Feedstatus bijgewerkt.';
        }
    } elseif ($action === 'delete_feed') {
        $idx = (int)($_POST['index'] ?? -1);
        if (isset($feeds[$idx])) {
            array_splice($feeds, $idx, 1);
            saveJson($feedsFile, array_values($feeds));
            $notice = 'Feed verwijderd.';
        }
    } elseif ($action === 'import_opml' && isset($_FILES['opml']) && $_FILES['opml']['error'] === UPLOAD_ERR_OK) {
        $xml = @simplexml_load_file($_FILES['opml']['tmp_name']);
        $added = 0;
        if ($xml && isset($xml->body)) {
            $existingUrls = array_column($feeds, 'url');
            $opmlFeeds    = [];
            collectOpmlFeeds($xml->body, '', $opmlFeeds);
            foreach ($opmlFeeds as $entry) {
                if (!in_array($entry['url'], $existingUrls, true)) {
                    $feeds[] = [
                        'name'     => $entry['name'],
                        'url'      => $entry['url'],
                        'enabled'  => true,
                        'category' => $entry['category'],
                    ];
                    $existingUrls[] = $entry['url'];
                    $added++;
                }
            }
            saveJson($feedsFile, array_values($feeds));
            forceRefreshNextLoad($cacheFile);
        }
        $notice = "{$added} feed(s) geïmporteerd uit OPML.";
    }
}

if (isset($_GET['export_opml'])) {
    header('Content-Type: text/xml; charset=UTF-8');
    header('Content-Disposition: attachment; filename="feeds.opml"');
    echo "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<opml version=\"2.0\">\n<head><title>RSS Feeds</title></head>\n<body>\n";
    $byCat = [];
    $noCat = [];
    foreach ($feeds as $f) {
        if ($f['category'] !== '') {
            $byCat[$f['category']][] = $f;
        } else {
            $noCat[] = $f;
        }
    }
    uksort($byCat, 'strnatcasecmp');
    foreach ($byCat as $catName => $catFeeds) {
        printf(
            "  <outline text=\"%s\" title=\"%s\">\n",
            htmlspecialchars($catName, ENT_QUOTES, 'UTF-8'),
            htmlspecialchars($catName, ENT_QUOTES, 'UTF-8')
        );
        foreach ($catFeeds as $f) {
            printf(
                "    <outline type=\"rss\" text=\"%s\" title=\"%s\" xmlUrl=\"%s\" />\n",
                htmlspecialchars($f['name'], ENT_QUOTES, 'UTF-8'),
                htmlspecialchars($f['name'], ENT_QUOTES, 'UTF-8'),
                htmlspecialchars($f['url'], ENT_QUOTES, 'UTF-8')
            );
        }
        echo "  </outline>\n";
    }
    foreach ($noCat as $f) {
        printf(
            "  <outline type=\"rss\" text=\"%s\" title=\"%s\" xmlUrl=\"%s\" />\n",
            htmlspecialchars($f['name'], ENT_QUOTES, 'UTF-8'),
            htmlspecialchars($f['name'], ENT_QUOTES, 'UTF-8'),
            htmlspecialchars($f['url'], ENT_QUOTES, 'UTF-8')
        );
    }
    echo "</body>\n</opml>\n";
    exit;
}

// --- FEEDS OPHALEN & SAMENVOEGEN MET HISTORIE ---
$activeFeeds = array_values(array_filter($feeds, fn($f) => $f['enabled']));
$items       = loadJsonArray($cacheFile);
$readIds     = $manageMode ? [] : loadJsonArray($stateFile);
$favorites   = $manageMode ? [] : loadJsonArray($favoritesFile); // associatief op item ID
$errors      = [];
$cacheValid  = file_exists($cacheFile) && (time() - filemtime($cacheFile) < ($cacheMinutes * 60));

if (!$manageMode && (!$cacheValid || empty($items) || $debug) && !empty($activeFeeds)) {
    // Bestaande historie indexeren op ID zodat we alleen nieuwe items verwerken
    $archiveById = [];
    foreach ($items as $existing) {
        if (!empty($existing['id'])) {
            $archiveById[$existing['id']] = $existing;
        }
    }

    $fetchedAny = false;
    libxml_use_internal_errors(true);
    $rawFeeds = fetchFeedsParallel($activeFeeds, $errors);

    foreach ($activeFeeds as $feedIdx => $feed) {
        $sourceName = $feed['name'];
        $url        = $feed['url'];
        $xmlString  = $rawFeeds[$feedIdx] ?? null;
        if (!$xmlString) continue;

        $xml = simplexml_load_string($xmlString, 'SimpleXMLElement', LIBXML_NOCDATA);
        unset($xmlString, $rawFeeds[$feedIdx]);
        if (!$xml) {
            $errors[] = "Ongeldige XML voor {$sourceName} ({$url})";
            continue;
        }

        $entries = [];
        if (isset($xml->channel->item)) {
            $entries = $xml->channel->item;
        } elseif (isset($xml->entry)) {
            $entries = $xml->entry;
        }

        $count = 0;
        foreach ($entries as $entry) {
            if ($maxItemsPerFeed > 0 && $count >= $maxItemsPerFeed) break;

            $title = trim((string)($entry->title ?? 'Geen titel'));
            $link  = '';
            if (isset($entry->link['href']) && (string)$entry->link['href'] !== '') {
                $link = trim((string)$entry->link['href']);
            } elseif (isset($entry->link)) {
                $link = trim((string)$entry->link);
            }

            $id = md5($sourceName . '|' . $link . '|' . $title);
            $count++;

            // Reeds gecachete items overslaan om CPU-werk (strip_tags/regex/date) te besparen
            if (isset($archiveById[$id])) {
                continue;
            }

            $dateStr   = (string)($entry->pubDate ?? $entry->updated ?? $entry->published ?? '');
            $timestamp = $dateStr ? strtotime($dateStr) : 0;
            if (!$timestamp) $timestamp = time();

            $rawDesc   = (string)($entry->description ?? $entry->summary ?? $entry->content ?? '');
            $cleanText = trim((string)preg_replace('/\s+/', ' ', strip_tags($rawDesc)));
            $desc      = mb_strimwidth($cleanText, 0, 180, '...');
            $fullDesc  = mb_strimwidth($cleanText, 0, 650, '...');

            $archiveById[$id] = [
                'id'        => $id,
                'source'    => $sourceName,
                'title'     => $title,
                'link'      => $link,
                'time'      => $timestamp,
                'desc'      => $desc,
                'full_desc' => $fullDesc,
            ];
            $fetchedAny = true;
        }

        unset($xml, $entries);
    }

    if ($fetchedAny) {
        $mergedItems = array_values($archiveById);
        usort($mergedItems, fn($a, $b) => $b['time'] <=> $a['time']);
        $items = array_slice($mergedItems, 0, $maxArchiveItems);
        saveJson($cacheFile, $items);
    } elseif (file_exists($cacheFile)) {
        // Geen nieuwe items: alleen cache-tijd bijwerken zonder bestand opnieuw te schrijven
        @touch($cacheFile);
    }
    unset($archiveById, $rawFeeds);
}

// --- HULP VOOR URL'S & REDIRECTS ---
$basePath = parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH) ?: 'rss.php';

$baseQuery = [];
if ($isEmbed) $baseQuery['embed'] = '1';
if ($embedLimit !== null) $baseQuery['limit'] = (string)$embedLimit;

$buildUrl = function(array $extra = []) use ($baseQuery): string {
    $merged = array_merge($baseQuery, $extra);
    return '?' . http_build_query($merged);
};

$currentParams = [];
if (!empty($_GET['favorites'])) $currentParams['favorites'] = '1';
if (!empty($_GET['category']))  $currentParams['category']  = (string)$_GET['category'];
if (!empty($_GET['feed']))      $currentParams['feed']      = (string)$_GET['feed'];

// --- ACTIES: GELEZEN / ONGELEZEN / FAVORIET / TOGGLE UNREAD / REFRESH ---
$isAjax = isset($_GET['ajax']);

if (isset($_GET['toggle_unread'])) {
    $settings['only_unread'] = !$settings['only_unread'];
    saveJson($settingsFile, $settings);
    header('Location: ' . $basePath . $buildUrl($currentParams));
    exit;
}

if (isset($_GET['read'])) {
    $id      = (string)$_GET['read'];
    $changed = false;
    if ($id === 'ALL' && isset($_POST['ids'])) {
        $ids = json_decode((string)$_POST['ids'], true);
        if (is_array($ids) && !empty($ids)) {
            $readIds = array_values(array_unique(array_merge($readIds, $ids)));
            $changed = true;
        }
    } elseif (!in_array($id, $readIds, true)) {
        $readIds[] = $id;
        $changed   = true;
    }
    if ($changed) {
        $readIds = array_slice($readIds, -$maxReadIds);
        saveJson($stateFile, $readIds);
    }
    if ($isAjax) {
        header('Content-Type: application/json; charset=UTF-8');
        echo json_encode(['ok' => true, 'status' => 'read']);
        exit;
    }
    header('Location: ' . $basePath . $buildUrl($currentParams));
    exit;
}

if (isset($_GET['unread'])) {
    $id       = (string)$_GET['unread'];
    $filtered = array_values(array_filter($readIds, fn($r) => $r !== $id));
    if (count($filtered) !== count($readIds)) {
        saveJson($stateFile, $filtered);
    }
    if ($isAjax) {
        header('Content-Type: application/json; charset=UTF-8');
        echo json_encode(['ok' => true, 'status' => 'unread']);
        exit;
    }
    header('Location: ' . $basePath . $buildUrl($currentParams));
    exit;
}

if (isset($_GET['fav'])) {
    $id    = (string)$_GET['fav'];
    $isFav = false;
    if (isset($favorites[$id])) {
        unset($favorites[$id]);
    } else {
        foreach ($items as $it) {
            if ($it['id'] === $id) {
                $favorites[$id] = $it;
                $isFav = true;
                break;
            }
        }
    }
    saveJson($favoritesFile, $favorites);
    if ($isAjax) {
        header('Content-Type: application/json; charset=UTF-8');
        echo json_encode(['ok' => true, 'fav' => $isFav, 'count' => count($favorites)]);
        exit;
    }
    header('Location: ' . $basePath . $buildUrl($currentParams));
    exit;
}

if (isset($_GET['refresh'])) {
    forceRefreshNextLoad($cacheFile);
    header('Location: ' . $basePath . $buildUrl($currentParams));
    exit;
}

// --- CATEGORIEËN & FILTERING ---
$uncategorizedKey = '__none__';
$onlyUnread       = (bool)$settings['only_unread'];
$showFavorites    = isset($_GET['favorites']);
$selectedCategory = (string)($_GET['category'] ?? '');
$selectedFeed     = (string)($_GET['feed'] ?? '');

$feedCategoryMap = [];
$categoryCounts  = []; // alle feeds per categorie (voor beheerpagina)
foreach ($feeds as $feed) {
    $feedCategoryMap[$feed['name']] = $feed['category'];
    if ($feed['category'] !== '') {
        $categoryCounts[$feed['category']] = ($categoryCounts[$feed['category']] ?? 0) + 1;
    }
}
uksort($categoryCounts, 'strnatcasecmp');
$allCategories = array_keys($categoryCounts);

$sidebarCategories  = [];
$uncategorizedFeeds = [];
$hasCategories      = false;
$readIdLookup       = [];
$totalUnreadCount   = 0;
$unreadByFeed       = [];
$unreadByCategory   = [];
$unreadUncat        = 0;
$unreadIds          = [];
$visibleItems       = [];

if (!$manageMode) {
    // Actieve feeds groeperen per categorie (voor sidebar & mobiele chips)
    foreach ($activeFeeds as $feed) {
        if ($feed['category'] !== '') {
            $sidebarCategories[$feed['category']][] = $feed;
        } else {
            $uncategorizedFeeds[] = $feed;
        }
    }
    uksort($sidebarCategories, 'strnatcasecmp');
    $hasCategories = !empty($sidebarCategories);

    // Ongelezen tellers op basis van alle gecachete items (niet alleen gefilterde weergave)
    $readIdLookup = array_flip($readIds);
    foreach ($items as $it) {
        if (isset($readIdLookup[$it['id']])) continue;
        $totalUnreadCount++;
        $src = (string)($it['source'] ?? '');
        $unreadByFeed[$src] = ($unreadByFeed[$src] ?? 0) + 1;
        $cat = $feedCategoryMap[$src] ?? '';
        if ($cat !== '') {
            $unreadByCategory[$cat] = ($unreadByCategory[$cat] ?? 0) + 1;
        } else {
            $unreadUncat++;
        }
    }

    if ($showFavorites) {
        $sourceItems = array_values($favorites);
        usort($sourceItems, fn($a, $b) => $b['time'] <=> $a['time']);
    } else {
        $sourceItems = $items;
    }

    if ($selectedFeed !== '') {
        $filteredItems = array_values(array_filter($sourceItems, fn($item) => $item['source'] === $selectedFeed));
    } elseif ($selectedCategory !== '') {
        if ($selectedCategory === $uncategorizedKey) {
            $filteredItems = array_values(array_filter(
                $sourceItems,
                fn($item) => ($feedCategoryMap[$item['source']] ?? '') === ''
            ));
        } else {
            $filteredItems = array_values(array_filter(
                $sourceItems,
                fn($item) => ($feedCategoryMap[$item['source']] ?? '') === $selectedCategory
            ));
        }
    } else {
        $filteredItems = $sourceItems;
    }

    $unreadItems  = array_values(array_filter($filteredItems, fn($item) => !isset($readIdLookup[$item['id']])));
    $unreadIds    = array_column($unreadItems, 'id');
    $visibleItems = ($onlyUnread && !$showFavorites) ? $unreadItems : $filteredItems;

    if ($embedLimit !== null) {
        $visibleItems = array_slice($visibleItems, 0, $embedLimit);
    }
}

$showSidebar           = (!$isEmbed && !$manageMode);
$selectedCategoryLabel = $selectedCategory === $uncategorizedKey ? 'Overig' : $selectedCategory;
$cssFile               = __DIR__ . '/rss.css';
$cssVer                = file_exists($cssFile) ? (string)filemtime($cssFile) : '1';
?>
<!DOCTYPE html>
<html lang="nl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>RSS Reader</title>
    <link rel="stylesheet" href="rss.css?v=<?= htmlspecialchars($cssVer, ENT_QUOTES, 'UTF-8') ?>">
</head>
<body<?= $isEmbed ? ' class="embed"' : '' ?>>
<div class="container <?= $showSidebar ? 'has-sidebar' : '' ?>">
    <header>
        <h1>
            <?php if ($manageMode): ?>
                Feeds beheren
            <?php elseif ($showFavorites): ?>
                Favorieten (<?= count($favorites) ?>)
            <?php elseif ($selectedFeed !== ''): ?>
                <?= htmlspecialchars($selectedFeed, ENT_QUOTES, 'UTF-8') ?> <span class="h1-sub">(<?= count($unreadIds) ?> ongelezen)</span>
            <?php elseif ($selectedCategory !== ''): ?>
                <?= htmlspecialchars($selectedCategoryLabel, ENT_QUOTES, 'UTF-8') ?> <span class="h1-sub">(<?= count($unreadIds) ?> ongelezen)</span>
            <?php else: ?>
                RSS Reader  2027-01-02 01:20 <span class="h1-sub">(<?= count($unreadIds) ?> ongelezen)</span>
            <?php endif; ?>
        </h1>
        <div class="actions">
            <?php if ($manageMode): ?>
                <a href="<?= htmlspecialchars($buildUrl(), ENT_QUOTES, 'UTF-8') ?>">Terug naar reader</a>
                <a href="<?= htmlspecialchars($buildUrl(['export_opml' => '1']), ENT_QUOTES, 'UTF-8') ?>">Export OPML</a>
                <a class="icon-btn" href="<?= htmlspecialchars($buildUrl(['logout' => '1']), ENT_QUOTES, 'UTF-8') ?>" title="Uitloggen" aria-label="Uitloggen">
                    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"></path>
                        <polyline points="16 17 21 12 16 7"></polyline>
                        <line x1="21" y1="12" x2="9" y2="12"></line>
                    </svg>
                </a>
            <?php else: ?>
                <a href="<?= htmlspecialchars($buildUrl(array_merge($currentParams, ['toggle_unread' => '1'])), ENT_QUOTES, 'UTF-8') ?>">
                    <?= $onlyUnread ? 'Toon ook gelezen' : 'Alleen ongelezen' ?>
                </a>
                <a class="icon-btn" href="<?= htmlspecialchars($buildUrl(['refresh' => '1']), ENT_QUOTES, 'UTF-8') ?>" title="Verversen" aria-label="Verversen">
                    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"></path>
                        <path d="M3 3v5h5"></path>
                        <path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"></path>
                        <path d="M16 16h5v5"></path>
                    </svg>
                </a>
                <a class="icon-btn" href="<?= htmlspecialchars($buildUrl(['manage' => '1']), ENT_QUOTES, 'UTF-8') ?>" title="Feeds beheren" aria-label="Feeds beheren">
                    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <circle cx="12" cy="12" r="3"></circle>
                        <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.09a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.09a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"></path>
                    </svg>
                </a>
                <a class="icon-btn" href="<?= htmlspecialchars($buildUrl(['debug' => '1']), ENT_QUOTES, 'UTF-8') ?>" title="Debug" aria-label="Debug">
                    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <rect x="8" y="6" width="8" height="14" rx="4"></rect>
                        <path d="M12 6V4"></path>
                        <path d="M10 4l-2-2"></path>
                        <path d="M14 4l2-2"></path>
                        <path d="M8 10H4"></path>
                        <path d="M16 10h4"></path>
                        <path d="M8 14H3"></path>
                        <path d="M16 14h5"></path>
                        <path d="M8.5 18L5 20"></path>
                        <path d="M15.5 18L19 20"></path>
                    </svg>
                </a>
                <?php if (!$showFavorites && count($unreadIds) > 0): ?>
                    <form method="POST" action="<?= htmlspecialchars($buildUrl(array_merge($currentParams, ['read' => 'ALL'])), ENT_QUOTES, 'UTF-8') ?>" style="display:inline;">
                        <input type="hidden" name="ids" value='<?= htmlspecialchars((string)json_encode($unreadIds), ENT_QUOTES, 'UTF-8') ?>'>
                        <button type="submit" class="icon-btn" title="Alles gelezen" aria-label="Alles gelezen">
                            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                <path d="M18 6 7 17l-5-5"></path>
                                <path d="m22 10-7.5 7.5L13 16"></path>
                            </svg>
                        </button>
                    </form>
                <?php endif; ?>
                <a class="icon-btn" href="<?= htmlspecialchars($buildUrl(['logout' => '1']), ENT_QUOTES, 'UTF-8') ?>" title="Uitloggen" aria-label="Uitloggen">
                    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"></path>
                        <polyline points="16 17 21 12 16 7"></polyline>
                        <line x1="21" y1="12" x2="9" y2="12"></line>
                    </svg>
                </a>
            <?php endif; ?>
        </div>
    </header>

    <?php if ($notice !== ''): ?>
        <div class="notice"><?= htmlspecialchars($notice, ENT_QUOTES, 'UTF-8') ?></div>
    <?php endif; ?>

    <?php if ($manageMode): ?>
        <div class="panel">
            <h2 class="section-title">Weergave-instellingen</h2>
            <form method="POST" class="form-row">
                <input type="hidden" name="action" value="save_settings">
                <label for="max_items_per_feed">Max items per feed:</label>
                <input id="max_items_per_feed" type="number" name="max_items_per_feed" min="0" value="<?= (int)$maxItemsPerFeed ?>" required>

                <button type="submit" class="btn">Opslaan</button>
            </form>
            <p class="hint">Tip: zet <strong>Max items per feed</strong> op <strong>0</strong> om altijd de hele feed in te lezen. Oude items blijven automatisch bewaard in je archief (max <?= (int)$maxArchiveItems ?> totaal; huidig: <?= count($items) ?>).</p>

            <hr class="sep">

            <h2 class="section-title">Feed toevoegen / OPML</h2>
            <datalist id="category-options">
                <?php foreach ($allCategories as $catOption): ?>
                    <option value="<?= htmlspecialchars($catOption, ENT_QUOTES, 'UTF-8') ?>"></option>
                <?php endforeach; ?>
            </datalist>
            <form method="POST" class="form-row">
                <input type="hidden" name="action" value="add_feed">
                <input type="text" name="name" placeholder="Naam (bijv. Tweakers)">
                <input type="url" name="url" placeholder="https://voorbeeld.nl/feed.xml" required>
                <input type="text" name="category" list="category-options" placeholder="Categorie (optioneel)">
                <button type="submit" class="btn">Toevoegen</button>
            </form>

            <form method="POST" enctype="multipart/form-data" class="form-row">
                <input type="hidden" name="action" value="import_opml">
                <input type="file" name="opml" accept=".opml,.xml,text/xml" required>
                <button type="submit" class="btn">Importeer OPML</button>
            </form>

            <?php if (!empty($categoryCounts)): ?>
                <hr class="sep">
                <h2 class="section-title">Categorieën</h2>
                <div class="cat-list">
                    <?php foreach ($categoryCounts as $catName => $catFeedCount): ?>
                        <div class="cat-manage-row">
                            <span class="cat-manage-badge"><?= $catFeedCount ?> <?= $catFeedCount === 1 ? 'feed' : 'feeds' ?></span>
                            <form method="POST" class="cat-form">
                                <input type="hidden" name="action" value="rename_category">
                                <input type="hidden" name="old_category" value="<?= htmlspecialchars($catName, ENT_QUOTES, 'UTF-8') ?>">
                                <input type="text" class="cat-input" name="new_category" value="<?= htmlspecialchars($catName, ENT_QUOTES, 'UTF-8') ?>" aria-label="Categorienaam" required>
                                <button type="submit" class="btn btn-sm">Hernoem</button>
                            </form>
                            <form method="POST" style="display:inline;" onsubmit="return confirm('Categorie loskoppelen van alle feeds? De feeds zelf blijven bestaan.');">
                                <input type="hidden" name="action" value="rename_category">
                                <input type="hidden" name="old_category" value="<?= htmlspecialchars($catName, ENT_QUOTES, 'UTF-8') ?>">
                                <input type="hidden" name="new_category" value="">
                                <button type="submit" class="btn btn-sm">Wis</button>
                            </form>
                        </div>
                    <?php endforeach; ?>
                </div>
                <p class="hint" style="margin-top:8px;">Tip: kies een bestaande categorie of typ een nieuwe naam in de tabel hieronder om een feed direct in te delen.</p>
            <?php endif; ?>

            <hr class="sep">

            <?php if (empty($feeds)): ?>
                <p style="color:#a1a1aa;margin:0;">Nog geen feeds toegevoegd.</p>
            <?php else: ?>
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Naam</th>
                                <th>Categorie</th>
                                <th>URL</th>
                                <th>Status</th>
                                <th>Acties</th>
                            </tr>
                        </thead>
                        <tbody>
                        <?php foreach ($feeds as $i => $feed): ?>
                            <tr>
                                <td><strong><?= htmlspecialchars($feed['name'], ENT_QUOTES, 'UTF-8') ?></strong></td>
                                <td>
                                    <form method="POST" class="cat-form">
                                        <input type="hidden" name="action" value="update_feed_category">
                                        <input type="hidden" name="index" value="<?= $i ?>">
                                        <input type="text"
                                               class="cat-input"
                                               name="category"
                                               list="category-options"
                                               value="<?= htmlspecialchars($feed['category'], ENT_QUOTES, 'UTF-8') ?>"
                                               placeholder="Geen categorie"
                                               aria-label="Categorie voor <?= htmlspecialchars($feed['name'], ENT_QUOTES, 'UTF-8') ?>">
                                        <button type="submit" class="btn btn-sm">Opslaan</button>
                                    </form>
                                </td>
                                <td class="url-cell" title="<?= htmlspecialchars($feed['url'], ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($feed['url'], ENT_QUOTES, 'UTF-8') ?></td>
                                <td><?= $feed['enabled'] ? 'Actief' : 'Uit' ?></td>
                                <td style="white-space:nowrap;">
                                    <form method="POST" style="display:inline;">
                                        <input type="hidden" name="action" value="toggle_feed">
                                        <input type="hidden" name="index" value="<?= $i ?>">
                                        <button type="submit" class="btn btn-sm"><?= $feed['enabled'] ? 'Uitzetten' : 'Aanzetten' ?></button>
                                    </form>
                                    <form method="POST" style="display:inline;" onsubmit="return confirm('Feed verwijderen?');">
                                        <input type="hidden" name="action" value="delete_feed">
                                        <input type="hidden" name="index" value="<?= $i ?>">
                                        <button type="submit" class="btn btn-sm">Verwijder</button>
                                    </form>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    <?php else: ?>
        <div class="reader-layout">
            <?php if ($showSidebar): ?>
                <aside class="sidebar" aria-label="Categorieën en feeds">
                    <a class="nav-item <?= (!$showFavorites && $selectedFeed === '' && $selectedCategory === '') ? 'active' : '' ?>"
                       href="<?= htmlspecialchars($buildUrl([]), ENT_QUOTES, 'UTF-8') ?>">
                        <span class="nav-label">Alle feeds</span>
                        <span class="nav-count <?= $totalUnreadCount > 0 ? 'has-unread' : '' ?>"><?= $totalUnreadCount ?></span>
                    </a>
                    <a class="nav-item <?= $showFavorites ? 'fav-active' : '' ?>"
                       href="<?= htmlspecialchars($buildUrl(['favorites' => '1']), ENT_QUOTES, 'UTF-8') ?>">
                        <span class="nav-label">&#9733; Favorieten</span>
                        <span class="nav-count"><?= count($favorites) ?></span>
                    </a>

                    <?php if (!empty($activeFeeds)): ?>
                        <hr class="nav-sep">
                        <?php if ($hasCategories): ?>
                            <div class="nav-section-label">Categorieën</div>
                            <?php foreach ($sidebarCategories as $catName => $catFeeds):
                                $catUnread   = $unreadByCategory[$catName] ?? 0;
                                $isCatActive = (!$showFavorites && $selectedFeed === '' && $selectedCategory === $catName);
                                $containsActiveFeed = false;
                                foreach ($catFeeds as $cf) {
                                    if (!$showFavorites && $selectedFeed === $cf['name']) {
                                        $containsActiveFeed = true;
                                        break;
                                    }
                                }
                                $groupKey = 'cat:' . $catName;
                            ?>
                                <div class="nav-group <?= ($isCatActive || $containsActiveFeed) ? 'keep-open' : '' ?>" data-cat-group="<?= htmlspecialchars($groupKey, ENT_QUOTES, 'UTF-8') ?>">
                                    <div class="nav-cat-row">
                                        <button type="button" class="nav-toggle" onclick="toggleCategoryGroup(this)" aria-label="Klap <?= htmlspecialchars($catName, ENT_QUOTES, 'UTF-8') ?> in of uit">
                                            <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                                <path d="m6 9 6 6 6-6"></path>
                                            </svg>
                                        </button>
                                        <a class="nav-item nav-cat-link <?= $isCatActive ? 'active' : '' ?>"
                                           href="<?= htmlspecialchars($buildUrl(['category' => $catName]), ENT_QUOTES, 'UTF-8') ?>">
                                            <span class="nav-label" title="<?= htmlspecialchars($catName, ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($catName, ENT_QUOTES, 'UTF-8') ?></span>
                                            <span class="nav-count <?= $catUnread > 0 ? 'has-unread' : '' ?>"><?= $catUnread ?></span>
                                        </a>
                                    </div>
                                    <div class="nav-feeds">
                                        <?php foreach ($catFeeds as $feed):
                                            $fUnread = $unreadByFeed[$feed['name']] ?? 0;
                                        ?>
                                            <a class="nav-item <?= (!$showFavorites && $selectedFeed === $feed['name']) ? 'active' : '' ?>"
                                               href="<?= htmlspecialchars($buildUrl(['feed' => $feed['name']]), ENT_QUOTES, 'UTF-8') ?>">
                                                <span class="nav-label" title="<?= htmlspecialchars($feed['name'], ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($feed['name'], ENT_QUOTES, 'UTF-8') ?></span>
                                                <span class="nav-count <?= $fUnread > 0 ? 'has-unread' : '' ?>"><?= $fUnread ?></span>
                                            </a>
                                        <?php endforeach; ?>
                                    </div>
                                </div>
                            <?php endforeach; ?>

                            <?php if (!empty($uncategorizedFeeds)):
                                $isUncatActive = (!$showFavorites && $selectedFeed === '' && $selectedCategory === $uncategorizedKey);
                                $uncatHasActiveFeed = false;
                                foreach ($uncategorizedFeeds as $uf) {
                                    if (!$showFavorites && $selectedFeed === $uf['name']) {
                                        $uncatHasActiveFeed = true;
                                        break;
                                    }
                                }
                            ?>
                                <div class="nav-group <?= ($isUncatActive || $uncatHasActiveFeed) ? 'keep-open' : '' ?>" data-cat-group="cat:__none__">
                                    <div class="nav-cat-row">
                                        <button type="button" class="nav-toggle" onclick="toggleCategoryGroup(this)" aria-label="Klap Overig in of uit">
                                            <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                                <path d="m6 9 6 6 6-6"></path>
                                            </svg>
                                        </button>
                                        <a class="nav-item nav-cat-link <?= $isUncatActive ? 'active' : '' ?>"
                                           href="<?= htmlspecialchars($buildUrl(['category' => $uncategorizedKey]), ENT_QUOTES, 'UTF-8') ?>">
                                            <span class="nav-label">Overig</span>
                                            <span class="nav-count <?= $unreadUncat > 0 ? 'has-unread' : '' ?>"><?= $unreadUncat ?></span>
                                        </a>
                                    </div>
                                    <div class="nav-feeds">
                                        <?php foreach ($uncategorizedFeeds as $feed):
                                            $fUnread = $unreadByFeed[$feed['name']] ?? 0;
                                        ?>
                                            <a class="nav-item <?= (!$showFavorites && $selectedFeed === $feed['name']) ? 'active' : '' ?>"
                                               href="<?= htmlspecialchars($buildUrl(['feed' => $feed['name']]), ENT_QUOTES, 'UTF-8') ?>">
                                                <span class="nav-label" title="<?= htmlspecialchars($feed['name'], ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($feed['name'], ENT_QUOTES, 'UTF-8') ?></span>
                                                <span class="nav-count <?= $fUnread > 0 ? 'has-unread' : '' ?>"><?= $fUnread ?></span>
                                            </a>
                                        <?php endforeach; ?>
                                    </div>
                                </div>
                            <?php endif; ?>
                        <?php else: ?>
                            <div class="nav-section-label">Feeds</div>
                            <?php foreach ($activeFeeds as $feed):
                                $fUnread = $unreadByFeed[$feed['name']] ?? 0;
                            ?>
                                <a class="nav-item <?= (!$showFavorites && $selectedFeed === $feed['name']) ? 'active' : '' ?>"
                                   href="<?= htmlspecialchars($buildUrl(['feed' => $feed['name']]), ENT_QUOTES, 'UTF-8') ?>">
                                    <span class="nav-label" title="<?= htmlspecialchars($feed['name'], ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($feed['name'], ENT_QUOTES, 'UTF-8') ?></span>
                                    <span class="nav-count <?= $fUnread > 0 ? 'has-unread' : '' ?>"><?= $fUnread ?></span>
                                </a>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    <?php endif; ?>
                </aside>
            <?php endif; ?>

            <main class="main-content">
                <div class="filters">
                    <?php if ($hasCategories): ?>
                        <div class="filter-row">
                            <a class="chip <?= (!$showFavorites && $selectedFeed === '' && $selectedCategory === '') ? 'active' : '' ?>"
                               href="<?= htmlspecialchars($buildUrl([]), ENT_QUOTES, 'UTF-8') ?>">
                                Alle feeds
                            </a>
                            <a class="chip <?= $showFavorites ? 'fav-active' : '' ?>"
                               href="<?= htmlspecialchars($buildUrl(['favorites' => '1']), ENT_QUOTES, 'UTF-8') ?>">
                                &#9733; Favorieten (<?= count($favorites) ?>)
                            </a>
                            <?php foreach (array_keys($sidebarCategories) as $catName): ?>
                                <a class="chip cat-chip <?= (!$showFavorites && $selectedFeed === '' && $selectedCategory === $catName) ? 'active' : '' ?>"
                                   href="<?= htmlspecialchars($buildUrl(['category' => $catName]), ENT_QUOTES, 'UTF-8') ?>">
                                    <?= htmlspecialchars($catName, ENT_QUOTES, 'UTF-8') ?>
                                </a>
                            <?php endforeach; ?>
                            <?php if (!empty($uncategorizedFeeds)): ?>
                                <a class="chip cat-chip <?= (!$showFavorites && $selectedFeed === '' && $selectedCategory === $uncategorizedKey) ? 'active' : '' ?>"
                                   href="<?= htmlspecialchars($buildUrl(['category' => $uncategorizedKey]), ENT_QUOTES, 'UTF-8') ?>">
                                    Overig
                                </a>
                            <?php endif; ?>
                        </div>
                        <?php
                            $chipFeeds = $activeFeeds;
                            if ($selectedCategory !== '') {
                                if ($selectedCategory === $uncategorizedKey) {
                                    $chipFeeds = $uncategorizedFeeds;
                                } elseif (isset($sidebarCategories[$selectedCategory])) {
                                    $chipFeeds = $sidebarCategories[$selectedCategory];
                                }
                            } elseif ($selectedFeed !== '' && isset($feedCategoryMap[$selectedFeed])) {
                                $activeFeedCat = $feedCategoryMap[$selectedFeed];
                                $chipFeeds = $activeFeedCat !== ''
                                    ? ($sidebarCategories[$activeFeedCat] ?? $activeFeeds)
                                    : $uncategorizedFeeds;
                            }
                        ?>
                        <?php if (!empty($chipFeeds)): ?>
                            <div class="filter-row">
                                <?php foreach ($chipFeeds as $feed): ?>
                                    <a class="chip <?= (!$showFavorites && $selectedFeed === $feed['name']) ? 'active' : '' ?>"
                                       href="<?= htmlspecialchars($buildUrl(['feed' => $feed['name']]), ENT_QUOTES, 'UTF-8') ?>">
                                        <?= htmlspecialchars($feed['name'], ENT_QUOTES, 'UTF-8') ?>
                                    </a>
                                <?php endforeach; ?>
                            </div>
                        <?php endif; ?>
                    <?php else: ?>
                        <div class="filter-row">
                            <a class="chip <?= (!$showFavorites && $selectedFeed === '' && $selectedCategory === '') ? 'active' : '' ?>"
                               href="<?= htmlspecialchars($buildUrl([]), ENT_QUOTES, 'UTF-8') ?>">
                                Alle feeds
                            </a>
                            <a class="chip <?= $showFavorites ? 'fav-active' : '' ?>"
                               href="<?= htmlspecialchars($buildUrl(['favorites' => '1']), ENT_QUOTES, 'UTF-8') ?>">
                                &#9733; Favorieten (<?= count($favorites) ?>)
                            </a>
                            <?php foreach ($activeFeeds as $feed): ?>
                                <a class="chip <?= (!$showFavorites && $selectedFeed === $feed['name']) ? 'active' : '' ?>"
                                   href="<?= htmlspecialchars($buildUrl(['feed' => $feed['name']]), ENT_QUOTES, 'UTF-8') ?>">
                                    <?= htmlspecialchars($feed['name'], ENT_QUOTES, 'UTF-8') ?>
                                </a>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                </div>

        <?php if (!empty($errors) && ($debug || empty($items))): ?>
            <div class="debug">
                <strong>Fouten bij het ophalen van feeds:</strong>
                <ul>
                    <?php foreach ($errors as $err): ?>
                        <li><?= htmlspecialchars($err, ENT_QUOTES, 'UTF-8') ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>

        <?php if (empty($visibleItems)): ?>
            <div class="empty">
                <?php if ($showFavorites): ?>
                    Nog geen favorieten bewaard. Klik op het sterretje (&#9734;) bij een artikel om het later terug te lezen.
                <?php elseif (empty($activeFeeds)): ?>
                    Nog geen actieve feeds. Klik op <strong>Feeds beheren</strong> om je eerste feed toe te voegen.
                <?php else: ?>
                    Geen items om te tonen.
                <?php endif; ?>
            </div>
        <?php else: ?>
            <?php $groupedItems = groupItemsByWeek($visibleItems); ?>
            <?php foreach ($groupedItems as $weekGroup):
                $groupCount = count($weekGroup['items']);
            ?>
                <div class="week-group">
                    <div class="week-header">
                        <span><?= htmlspecialchars($weekGroup['label'], ENT_QUOTES, 'UTF-8') ?></span>
                        <span class="week-count"><?= $groupCount ?> <?= $groupCount === 1 ? 'item' : 'items' ?></span>
                    </div>
                    <div class="feed-list">
                        <?php foreach ($weekGroup['items'] as $item):
                            $isRead        = isset($readIdLookup[$item['id']]);
                            $isFav         = isset($favorites[$item['id']]);
                            $detailText    = (string)($item['full_desc'] ?? $item['desc'] ?? '');
                            $favUrl        = htmlspecialchars($buildUrl(array_merge($currentParams, ['fav' => $item['id']])), ENT_QUOTES, 'UTF-8');
                            $readOnlyUrl   = htmlspecialchars($buildUrl(array_merge($currentParams, ['read' => $item['id']])), ENT_QUOTES, 'UTF-8');
                            $unreadOnlyUrl = htmlspecialchars($buildUrl(array_merge($currentParams, ['unread' => $item['id']])), ENT_QUOTES, 'UTF-8');
                            $readUrl       = $isRead ? $unreadOnlyUrl : $readOnlyUrl;
                            $rawLink       = (string)($item['link'] ?? '');
                            $extUrl        = preg_match('#^https?://#i', $rawLink)
                                ? htmlspecialchars($rawLink, ENT_QUOTES, 'UTF-8')
                                : '';
                        ?>
                            <div class="row-item <?= $isRead ? 'read' : '' ?>"
                                 data-id="<?= htmlspecialchars($item['id'], ENT_QUOTES, 'UTF-8') ?>"
                                 data-read-url="<?= $readOnlyUrl ?>"
                                 data-unread-url="<?= $unreadOnlyUrl ?>">
                                <div class="row-summary" onclick="toggleRow(this, event)">
                                    <span class="row-source" title="<?= htmlspecialchars($item['source'], ENT_QUOTES, 'UTF-8') ?>">
                                        <?= htmlspecialchars($item['source'], ENT_QUOTES, 'UTF-8') ?>
                                    </span>
                                    <span class="row-title" title="<?= htmlspecialchars($item['title'], ENT_QUOTES, 'UTF-8') ?>">
                                        <?= htmlspecialchars($item['title'], ENT_QUOTES, 'UTF-8') ?>
                                    </span>
                                    <span class="row-time"><?= date('d-m H:i', (int)$item['time']) ?></span>
                                    <span class="row-actions">
                                        <a class="fav-btn <?= $isFav ? 'active' : '' ?>"
                                           title="<?= $isFav ? 'Verwijder uit favorieten' : 'Bewaar als favoriet' ?>"
                                           href="<?= $favUrl ?>">
                                            <?= $isFav ? '&#9733;' : '&#9734;' ?>
                                        </a>
                                        <a class="mark-btn"
                                           href="<?= $readUrl ?>"
                                           title="<?= $isRead ? 'Markeer als ongelezen' : 'Markeer als gelezen' ?>"
                                           aria-label="<?= $isRead ? 'Markeer als ongelezen' : 'Markeer als gelezen' ?>">
                                            <?php if ($isRead): ?>
                                                <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                                    <path d="M3 12a9 9 0 1 0 3-6.7L3 8"></path>
                                                    <path d="M3 3v5h5"></path>
                                                </svg>
                                            <?php else: ?>
                                                <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                                    <path d="M20 6 9 17l-5-5"></path>
                                                </svg>
                                            <?php endif; ?>
                                        </a>
                                    </span>
                                </div>
                                <div class="row-details">
                                    <?php if ($detailText !== ''): ?>
                                        <div><?= htmlspecialchars($detailText, ENT_QUOTES, 'UTF-8') ?></div>
                                    <?php else: ?>
                                        <div class="row-meta-sub">Geen samenvatting beschikbaar in deze feed.</div>
                                    <?php endif; ?>
                                    <div class="row-links">
                                        <?php if ($extUrl !== ''): ?>
                                            <a class="ext-link" href="<?= $extUrl ?>" target="_blank" rel="noopener noreferrer">Open artikel &nearr;</a>
                                        <?php else: ?>
                                            <span class="row-meta-sub">Geen geldige artikel-URL in deze feed.</span>
                                        <?php endif; ?>
                                        <span class="row-meta-sub">
                                            <?= htmlspecialchars($item['source'], ENT_QUOTES, 'UTF-8') ?>
                                            <?php $itemCat = $feedCategoryMap[$item['source']] ?? ''; if ($itemCat !== ''): ?>
                                                &bull; <?= htmlspecialchars($itemCat, ENT_QUOTES, 'UTF-8') ?>
                                            <?php endif; ?>
                                            &bull; <?= date('d-m-Y H:i', (int)$item['time']) ?>
                                        </span>
                                    </div>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            <?php endforeach; ?>
        <?php endif; ?>
            </main>
        </div>
    <?php endif; ?>
</div>
<script>
const SVG_CHECK = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"></path></svg>';
const SVG_UNDO  = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"></path><path d="M3 3v5h5"></path></svg>';

function toggleRow(summaryEl, event) {
    if (event.target.closest('a, button, form')) return;
    var row = summaryEl.closest('.row-item');
    if (row) row.classList.toggle('open');
}

function setRowReadState(row, isRead) {
    if (!row) return;
    var btn = row.querySelector('.mark-btn');
    var url = isRead ? row.getAttribute('data-read-url') : row.getAttribute('data-unread-url');
    if (!url) return;

    fetch(url + '&ajax=1', { credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (data) {
            if (!data.ok) return;
            row.classList.toggle('read', isRead);
            if (btn) {
                btn.setAttribute('href', isRead ? row.getAttribute('data-unread-url') : row.getAttribute('data-read-url'));
                btn.setAttribute('title', isRead ? 'Markeer als ongelezen' : 'Markeer als gelezen');
                btn.setAttribute('aria-label', isRead ? 'Markeer als ongelezen' : 'Markeer als gelezen');
                btn.innerHTML = isRead ? SVG_UNDO : SVG_CHECK;
            }
        })
        .catch(function () {});
}

document.addEventListener('click', function (e) {
    // 1. Vinkje (gelezen / ongelezen) via AJAX
    var markBtn = e.target.closest('.mark-btn');
    if (markBtn) {
        e.preventDefault();
        var row = markBtn.closest('.row-item');
        if (!row) return;
        var willBeRead = !row.classList.contains('read');
        setRowReadState(row, willBeRead);
        return;
    }

    // 2. Sterretje (favoriet) via AJAX
    var favBtn = e.target.closest('.fav-btn');
    if (favBtn) {
        e.preventDefault();
        var url = favBtn.getAttribute('href');
        fetch(url + '&ajax=1', { credentials: 'same-origin' })
            .then(function (r) { return r.json(); })
            .then(function (data) {
                if (!data.ok) return;
                favBtn.classList.toggle('active', data.fav);
                favBtn.innerHTML = data.fav ? '&#9733;' : '&#9734;';
                favBtn.setAttribute('title', data.fav ? 'Verwijder uit favorieten' : 'Bewaar als favoriet');
            })
            .catch(function () {});
        return;
    }

    // 3. Automatisch als gelezen markeren bij klikken op "Open artikel"
    var extLink = e.target.closest('a.ext-link');
    if (extLink) {
        var row = extLink.closest('.row-item');
        if (row && !row.classList.contains('read')) {
            setRowReadState(row, true);
        }
    }
});

function getCollapsedCategories() {
    try {
        var raw = localStorage.getItem('rss_collapsed_cats');
        var parsed = raw ? JSON.parse(raw) : [];
        return Array.isArray(parsed) ? parsed : [];
    } catch (e) {
        return [];
    }
}

function toggleCategoryGroup(btn) {
    var group = btn.closest('.nav-group');
    if (!group) return;
    var key = group.getAttribute('data-cat-group');
    var collapsed = group.classList.toggle('collapsed');
    if (!key) return;
    var list = getCollapsedCategories();
    var idx = list.indexOf(key);
    if (collapsed && idx === -1) {
        list.push(key);
    } else if (!collapsed && idx !== -1) {
        list.splice(idx, 1);
    }
    try {
        localStorage.setItem('rss_collapsed_cats', JSON.stringify(list));
    } catch (e) {}
}

(function restoreCollapsedCategories() {
    var list = getCollapsedCategories();
    if (!list.length) return;
    document.querySelectorAll('.nav-group[data-cat-group]').forEach(function (group) {
        if (group.classList.contains('keep-open')) return;
        var key = group.getAttribute('data-cat-group');
        if (list.indexOf(key) !== -1) {
            group.classList.add('collapsed');
        }
    });
})();
</script>
</body>
</html>