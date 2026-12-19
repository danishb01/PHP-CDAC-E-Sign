<?php

return [
    'txn_prefix' => env('ESIGN_TXN_PREFIX', '999-APP'),
    'p12_path' => env('ESIGN_P12_PATH', ''),
    'p12_password' => env('ESIGN_P12_PASSWORD', ''),
    'gateway_url' => env('ESIGN_GATEWAY_URL', 'https://nic-esignstaging.nic.in/eSign21/acceptClient'),
    'response_base_url' => env('ESIGN_RESPONSE_BASE_URL', 'https://nic-esignstaging.nic.in/eSign21/response'),
    'client_request_url' => env('ESIGN_CLIENT_REQUEST_URL', ''),
    'esp_public_cert_path' => env('ESIGN_ESP_PUBLIC_CERT_PATH', ''),
    'auth_mode' => env('ESIGN_AUTH_MODE', '1'),
];
