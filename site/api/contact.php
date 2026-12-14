<?php
// Public entry point for the contact form. All logic is in ContactHandler
// (php/src), deployed with its vendor folder to api/_app/, which denies all
// direct web access. Configuration (SMTP credentials included) is read from a
// file outside the web root and outside git:
//   1. the path in the BELOMONT_CONTACT_CONFIG environment variable, or
//   2. ../../belomont-private/contact.php (beside public_html on the host).
declare(strict_types=1);

ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

$autoload = is_file(__DIR__ . '/_app/vendor/autoload.php')
    ? __DIR__ . '/_app/vendor/autoload.php'          // deployed
    : dirname(__DIR__, 2) . '/php/vendor/autoload.php'; // local development

$configFile = getenv('BELOMONT_CONTACT_CONFIG') ?: dirname(__DIR__, 2) . '/belomont-private/contact.php';

header('Cache-Control: no-store');
if (!is_file($autoload) || !is_file($configFile)) {
    error_log('contact: missing autoloader or configuration');
    http_response_code(503);
    header('Content-Type: application/json; charset=utf-8');
    echo '{"ok":false,"error":"server"}';
    exit;
}

require $autoload;
/** @var array<string, mixed> $config */
$config = require $configFile;

$result = (new Belomont\ContactHandler($config))->handle(
    $_SERVER['REQUEST_METHOD'] ?? 'GET',
    $_POST,
    array_map('strval', array_filter($_SERVER, 'is_scalar')),
);

http_response_code($result['status']);
foreach ($result['headers'] as $name => $value) {
    header($name . ': ' . $value);
}
echo $result['body'];
