# PHP-CDAC-E-Sign (`danishb01/php-cdac-esign`)

Framework-agnostic PHP library for **eSign 2.1 (C-DAC e-Hastakshar / NIC eSign Gateway)**. Works seamlessly with **Laravel**, **CodeIgniter 3/4**, or **plain PHP 8.2+**.

---

## 1. Requirements

- PHP `>= 8.2`
- Extensions: `ext-openssl`, `ext-dom`, `ext-hash`
- `robrichards/xmlseclibs` (installed automatically by Composer)
- Your organization's `.p12` / `.pfx` signing certificate issued for eSign 2.1

---

## 2. Installation

```bash
composer require danishb01/php-cdac-esign
```

### Laravel Auto-Configuration
Laravel automatically discovers `UniversalESign\Laravel\ESignServiceProvider`, registers `config('esign.*')`, and binds `ESignConfig` and `ESignClient` in the service container.

To publish `config/esign.php` into your Laravel project:
```bash
php artisan vendor:publish --tag=esign-config
```

---

## 3. Environment Variables (`.env`)

Add these variables to your `.env`:

```dotenv
ESIGN_TXN_PREFIX=999-APP
ESIGN_P12_PATH=/absolute/path/to/certificate.p12
ESIGN_P12_PASSWORD=your-p12-password
ESIGN_GATEWAY_URL=https://nic-esignstaging.nic.in/eSign21/acceptClient
ESIGN_RESPONSE_BASE_URL=https://nic-esignstaging.nic.in/eSign21/response
ESIGN_CLIENT_REQUEST_URL=https://your-domain.com/esign/callback
ESIGN_ESP_PUBLIC_CERT_PATH=/absolute/path/to/esp-public.cer
ESIGN_AUTH_MODE=1
```

| Variable | Description |
|---|---|
| `ESIGN_TXN_PREFIX` | Transaction prefix assigned for your application (e.g. `999-APP`). |
| `ESIGN_P12_PATH` | Absolute path to your `.p12` / `.pfx` signing certificate. |
| `ESIGN_P12_PASSWORD` | Password for the `.p12` / `.pfx` file. |
| `ESIGN_GATEWAY_URL` | NIC / C-DAC eSign 2.1 gateway endpoint (`acceptClient`). |
| `ESIGN_RESPONSE_BASE_URL` | Gateway response wrapper URL (`response`). |
| `ESIGN_CLIENT_REQUEST_URL` | Your public CSRF-exempt callback URL receiving the `respon` POST. |
| `ESIGN_ESP_PUBLIC_CERT_PATH` | Optional ESP public `.cer` file to verify `<EsignResp>` XML signatures. |
| `ESIGN_AUTH_MODE` | `1` = Aadhaar OTP, `2` = Fingerprint, `3` = IRIS. |

---

## 4. End-to-End eSign 2.1 Workflow

1. **Prepare PDF & Signed Request XML (`initiate()`):**
   - Appends an incremental PDF signature `/ByteRange` + zero-padded `/Contents` placeholder to your unsigned PDF and saves `prepared.pdf` on disk.
   - Computes the `SHA-256` hex hash over the ByteRange and builds `<Esign ver="2.1" ...>` XML signed with your `.p12` certificate (W3C XMLDSig).
2. **Browser Redirect to Gateway:**
   - Your view auto-submits an HTML `<form method="POST">` with `xml`, `username`, `clientrequestURL`, and `Content-Type=Application/xml` to `ESIGN_GATEWAY_URL`.
3. **Aadhaar OTP Authentication:**
   - The signatory completes Aadhaar/VID OTP authentication on the eSign Gateway.
4. **Callback & PKCS#7 Signature Embedding (`complete()`):**
   - The gateway POSTs `respon` (signed `<EsignResp>` XML) to your `ESIGN_CLIENT_REQUEST_URL` (ensure this route is **CSRF-exempt**).
   - `complete()` verifies the response XML, extracts `<DocSignature>`, and patches the PKCS#7 bytes directly into the `/Contents` slot of `prepared.pdf` to produce `signed.pdf`.

---

## 5. Usage Examples

### Laravel
```php
use UniversalESign\ESignClient;

// 1. Initiate (e.g. in your controller)
public function start(ESignClient $client)
{
    $init = $client->initiate(
        storage_path('app/unsigned.pdf'),
        storage_path('app/prepared.pdf'),
        [
            'docInfo' => 'Official Certificate',
            'name' => 'Authorized Signatory',
            'location' => 'India',
        ]
    );

    // Save $init['txn'] in DB, then auto-POST $init['formFields'] to $init['gatewayUrl']
}

// 2. Callback (CSRF-exempt POST route matching ESIGN_CLIENT_REQUEST_URL)
public function callback(Request $request, ESignClient $client)
{
    $result = $client->complete(
        (string) $request->input('respon'),
        storage_path('app/prepared.pdf'),
        storage_path('app/signed.pdf')
    );
}
```

### CodeIgniter / Plain PHP
```php
require 'vendor/autoload.php';

use UniversalESign\ESignClient;
use UniversalESign\ESignConfig;

$config = new ESignConfig(
    txnPrefix: '999-APP',
    p12Path: '/path/to/cert.p12',
    p12Password: 'your-p12-password',
    gatewayUrl: 'https://esign.example.com/eSign21/acceptClient',
    responseBaseUrl: 'https://esign.example.com/eSign21/response',
    clientRequestUrl: 'https://your-app.example.com/esign/callback',
);

$client = new ESignClient($config);
$init = $client->initiate('/tmp/unsigned.pdf', '/tmp/prepared.pdf', [
    'docInfo' => 'Document',
    'name' => 'Authorized Signatory',
    'location' => 'India',
]);
```
