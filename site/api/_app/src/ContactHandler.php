<?php
// Contact form handler for the Belomont52 website.
//
// - POST only; checks the Origin (or Referer) against the configured hosts.
// - Validates and limits every field on the server; rejects CR/LF in header
//   fields; the message is sent as plain text, so no HTML can be injected.
// - Spam: a honeypot field (silently accepted, never sent), a minimum fill
//   time when the browser supplied one, and a per-IP rate limit. The IP is
//   stored only as a salted SHA-256 hash, in files outside the web root, and
//   entries are deleted after 24 hours.
// - From is our own address; Reply-To is the visitor. Nothing is stored.
// - Public errors are generic. JSON for fetch requests; a 303 redirect back
//   to the contact page (#sent or #not-sent) for plain form posts.
// - Transport "log" writes the message to an outbox folder and never sends:
//   used for local development and tests.
declare(strict_types=1);

namespace Belomont;

use PHPMailer\PHPMailer\PHPMailer;

final class ContactHandler
{
    private const TOPICS = ['stay', 'booking', 'other'];
    private const TOPIC_LABEL = ['stay' => 'A stay', 'booking' => 'An existing booking', 'other' => 'Something else'];
    private const LIMITS = ['name' => 100, 'email' => 254, 'phone' => 40, 'message' => 5000];
    private const RETURN_TO = ['en' => '/contact/', 'pt' => '/pt/contactos/'];

    /** @param array<string, mixed> $config */
    public function __construct(private array $config)
    {
    }

    /**
     * @param array<string, mixed> $post
     * @param array<string, string> $server
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    public function handle(string $method, array $post, array $server): array
    {
        $json = str_contains(strtolower($server['HTTP_ACCEPT'] ?? ''), 'application/json');
        $lang = ($post['lang'] ?? '') === 'pt' ? 'pt' : 'en';

        if ($method !== 'POST') {
            return $this->reply($json, $lang, 405, ['ok' => false, 'error' => 'method'], ['Allow' => 'POST']);
        }
        if (!$this->originAllowed($server)) {
            return $this->reply($json, $lang, 403, ['ok' => false, 'error' => 'origin']);
        }

        // Test hook: forces a server error. Honoured only when the config allows it (dev).
        if (!empty($this->config['allowTestHeaders']) && ($server['HTTP_X_TEST_FORCE'] ?? '') === 'fail') {
            return $this->reply($json, $lang, 500, ['ok' => false, 'error' => 'server']);
        }

        // Honeypot: bots fill every field. Pretend it worked; send nothing.
        if (trim((string) ($post['website'] ?? '')) !== '') {
            return $this->reply($json, $lang, 200, ['ok' => true]);
        }

        // Minimum fill time, when the page's script supplied a start time.
        $ts = (string) ($post['ts'] ?? '');
        if ($ts !== '' && ctype_digit($ts)) {
            $elapsed = (int) floor(microtime(true) * 1000) - (int) $ts;
            if ($elapsed < (int) ($this->config['minFillMs'] ?? 3000)) {
                return $this->reply($json, $lang, 400, ['ok' => false, 'error' => 'spam']);
            }
        }

        [$data, $fields] = $this->validate($post);
        if ($fields) {
            return $this->reply($json, $lang, 422, ['ok' => false, 'error' => 'invalid', 'fields' => $fields]);
        }

        if (!$this->rateAllowed((string) ($server['REMOTE_ADDR'] ?? ''))) {
            return $this->reply($json, $lang, 429, ['ok' => false, 'error' => 'rate']);
        }

        try {
            $this->send($data, $lang);
        } catch (\Throwable $e) {
            error_log('contact: send failed: ' . $e->getMessage());
            return $this->reply($json, $lang, 500, ['ok' => false, 'error' => 'server']);
        }
        return $this->reply($json, $lang, 200, ['ok' => true]);
    }

    /**
     * @param array<string, mixed> $post
     * @return array{0: array<string, string>, 1: array<string, string>}
     */
    public function validate(array $post): array
    {
        $get = static fn (string $k): string => is_string($post[$k] ?? null) ? trim($post[$k]) : '';
        $d = [
            'name' => $get('name'),
            'email' => $get('email'),
            'phone' => $get('phone'),
            'topic' => $get('topic'),
            'message' => str_replace("\r\n", "\n", $get('message')),
        ];
        $f = [];
        foreach (['name', 'email', 'phone', 'message'] as $k) {
            if (!mb_check_encoding($d[$k], 'UTF-8')) {
                $f[$k] = 'required';
            } elseif (mb_strlen($d[$k]) > self::LIMITS[$k]) {
                $f[$k] = 'long';
            }
        }
        // Header fields: no line breaks or control characters.
        foreach (['name', 'email', 'phone'] as $k) {
            if (!isset($f[$k]) && preg_match('/[\x00-\x1F\x7F]/u', $d[$k])) {
                $f[$k] = $k === 'email' ? 'email' : 'required';
            }
        }
        if (!isset($f['name']) && $d['name'] === '') {
            $f['name'] = 'required';
        }
        if (!isset($f['email'])) {
            if ($d['email'] === '') {
                $f['email'] = 'required';
            } elseif (!filter_var($d['email'], FILTER_VALIDATE_EMAIL)) {
                $f['email'] = 'email';
            }
        }
        if (!isset($f['phone']) && $d['phone'] !== '' && !preg_match('/^[0-9+()\/.\s-]{5,40}$/', $d['phone'])) {
            $f['phone'] = 'required';
        }
        if (!isset($f['message'])) {
            if ($d['message'] === '') {
                $f['message'] = 'required';
            } elseif (mb_strlen($d['message']) < 10) {
                $f['message'] = 'short';
            }
        }
        if (!in_array($d['topic'], self::TOPICS, true)) {
            $d['topic'] = '';
        }
        return [$d, $f];
    }

    /** @param array<string, string> $server */
    private function originAllowed(array $server): bool
    {
        $allowed = (array) ($this->config['allowedOrigins'] ?? []);
        $origin = $server['HTTP_ORIGIN'] ?? '';
        if ($origin !== '') {
            return in_array(rtrim($origin, '/'), $allowed, true);
        }
        $ref = $server['HTTP_REFERER'] ?? '';
        if ($ref !== '') {
            $p = parse_url($ref);
            $o = ($p['scheme'] ?? '') . '://' . ($p['host'] ?? '') . (isset($p['port']) ? ':' . $p['port'] : '');
            return in_array($o, $allowed, true);
        }
        // Neither header: allow only if the browser does not say it is cross-site.
        return ($server['HTTP_SEC_FETCH_SITE'] ?? 'same-origin') !== 'cross-site';
    }

    private function rateAllowed(string $ip): bool
    {
        $dir = (string) ($this->config['rateDir'] ?? '');
        if ($dir === '') {
            return true;
        }
        if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
            error_log('contact: rate directory not writable');
            return true; // fail open: never block real guests because of a disk problem
        }
        $now = time();
        $window = (int) ($this->config['rateWindow'] ?? 3600);
        $max = (int) ($this->config['rateMax'] ?? 5);

        // Housekeeping: remove entries not touched for 24 hours.
        foreach (glob($dir . '/*.json') ?: [] as $old) {
            if (@filemtime($old) < $now - 86400) {
                @unlink($old);
            }
        }

        $hash = hash('sha256', (string) ($this->config['rateSalt'] ?? '') . '|' . $ip);
        $file = $dir . '/' . $hash . '.json';
        $fh = @fopen($file, 'c+');
        if (!$fh) {
            return true;
        }
        flock($fh, LOCK_EX);
        $hits = json_decode((string) stream_get_contents($fh), true);
        $hits = array_values(array_filter(is_array($hits) ? $hits : [], static fn ($t) => is_int($t) && $t > $now - $window));
        $ok = count($hits) < $max;
        if ($ok) {
            $hits[] = $now;
        }
        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, json_encode($hits));
        flock($fh, LOCK_UN);
        fclose($fh);
        return $ok;
    }

    /** @param array<string, string> $d */
    private function send(array $d, string $lang): void
    {
        $topic = $d['topic'] !== '' ? self::TOPIC_LABEL[$d['topic']] : 'General';
        $subject = sprintf('Website enquiry (%s): %s', $topic, mb_substr($d['name'], 0, 60));
        $body = implode("\n", [
            'Name: ' . $d['name'],
            'Email: ' . $d['email'],
            'Phone: ' . ($d['phone'] !== '' ? $d['phone'] : '-'),
            'Topic: ' . $topic,
            'Site language: ' . strtoupper($lang),
            '',
            $d['message'],
            '',
            '--',
            'Sent from the contact form on belomonteguesthouse.pt. Reply to this email to answer the guest.',
        ]);

        $m = new PHPMailer(true);
        $m->CharSet = PHPMailer::CHARSET_UTF8;
        $m->Encoding = PHPMailer::ENCODING_QUOTED_PRINTABLE;
        $m->setFrom((string) $this->config['from'], (string) ($this->config['fromName'] ?? 'Belomont52 website'), false);
        $m->addAddress((string) $this->config['to']);
        $m->addReplyTo($d['email'], $d['name']);
        $m->Subject = $subject;
        $m->isHTML(false);
        $m->Body = $body;
        $m->XMailer = ' ';

        $transport = (string) ($this->config['transport'] ?? 'log');
        if ($transport === 'smtp') {
            $s = (array) $this->config['smtp'];
            $m->isSMTP();
            $m->Host = (string) $s['host'];
            $m->Port = (int) ($s['port'] ?? 465);
            $m->SMTPSecure = ($s['secure'] ?? 'ssl') === 'tls' ? PHPMailer::ENCRYPTION_STARTTLS : PHPMailer::ENCRYPTION_SMTPS;
            $m->SMTPAuth = true;
            $m->Username = (string) $s['username'];
            $m->Password = (string) $s['password'];
            $m->Timeout = 15;
            $m->send();
            return;
        }

        // "log": write the complete message to the outbox, never send.
        $dir = (string) ($this->config['outboxDir'] ?? '');
        if ($dir === '' || (!is_dir($dir) && !@mkdir($dir, 0700, true))) {
            throw new \RuntimeException('outbox not writable');
        }
        $m->preSend();
        $file = sprintf('%s/%s-%s.eml', $dir, date('Ymd-His'), bin2hex(random_bytes(3)));
        if (file_put_contents($file, $m->getSentMIMEMessage()) === false) {
            throw new \RuntimeException('outbox write failed');
        }
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, string> $extra
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private function reply(bool $json, string $lang, int $status, array $payload, array $extra = []): array
    {
        $headers = ['Cache-Control' => 'no-store', 'X-Content-Type-Options' => 'nosniff'] + $extra;
        if ($json) {
            return [
                'status' => $status,
                'headers' => $headers + ['Content-Type' => 'application/json; charset=utf-8'],
                'body' => (string) json_encode($payload),
            ];
        }
        $to = self::RETURN_TO[$lang] . (!empty($payload['ok']) ? '#sent' : '#not-sent');
        return ['status' => 303, 'headers' => $headers + ['Location' => $to], 'body' => ''];
    }
}
